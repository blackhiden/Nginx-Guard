package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/store"
)

func TestPasswordHashUsesArgon2idAndNeverContainsPassword(t *testing.T) {
	t.Parallel()

	password := "correct-horse-battery-staple"
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword() returned an error: %v", err)
	}
	if len(hash) == 0 || hash == password || !contains(hash, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Fatalf("password hash = %q", hash)
	}
	if err := VerifyPassword(hash, password); err != nil {
		t.Fatalf("VerifyPassword() returned an error: %v", err)
	}
	if err := VerifyPassword(hash, "wrong-password-123"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("VerifyPassword(wrong) error = %v", err)
	}
}

func TestServiceBootstrapLoginSessionCSRFAndLogout(t *testing.T) {
	t.Parallel()

	service, users, sessions, audits := newTestService(t)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	service.now = func() time.Time { return now }
	admin, err := service.Bootstrap(context.Background(), "Admin", "correct-horse-battery-staple", "local:1000", "bootstrap")
	if err != nil {
		t.Fatalf("Bootstrap() returned an error: %v", err)
	}
	if admin.Role != store.RoleAdmin || admin.PasswordHash != "" || users.users[admin.ID].PasswordHash == "correct-horse-battery-staple" {
		t.Fatalf("admin = %#v, stored = %#v", admin, users.users[admin.ID])
	}
	if _, err := service.Bootstrap(context.Background(), "other", "correct-horse-battery-staple", "local:1000", "bootstrap"); !errors.Is(err, ErrBootstrapComplete) {
		t.Fatalf("second Bootstrap() error = %v, want complete", err)
	}
	credentials, err := service.Login(context.Background(), "admin", "correct-horse-battery-staple", "127.0.0.1", "test agent", "login")
	if err != nil {
		t.Fatalf("Login() returned an error: %v", err)
	}
	if credentials.Token == "" || credentials.CSRFToken == "" || credentials.Token == credentials.CSRFToken || credentials.Principal.Role != store.RoleAdmin {
		t.Fatalf("credentials = %#v", credentials)
	}
	stored := sessions.sessions[credentials.Principal.SessionID]
	if stored.TokenHash == credentials.Token || stored.CSRFHash == credentials.CSRFToken || stored.TokenHash == "" || stored.CSRFHash == "" {
		t.Fatalf("stored session contains raw token: %#v", stored)
	}
	principal, err := service.AuthenticateSession(context.Background(), credentials.Token)
	if err != nil || principal.UserID != admin.ID {
		t.Fatalf("AuthenticateSession() = %#v, %v", principal, err)
	}
	if err := service.ValidateCSRF(context.Background(), credentials.Principal.SessionID, credentials.CSRFToken); err != nil {
		t.Fatalf("ValidateCSRF() returned an error: %v", err)
	}
	if err := service.ValidateCSRF(context.Background(), credentials.Principal.SessionID, "wrong-token"); !errors.Is(err, ErrInvalidCSRF) {
		t.Fatalf("ValidateCSRF(wrong) error = %v", err)
	}
	if err := service.Logout(context.Background(), principal, "logout"); err != nil {
		t.Fatalf("Logout() returned an error: %v", err)
	}
	if _, err := service.AuthenticateSession(context.Background(), credentials.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("AuthenticateSession() after logout error = %v", err)
	}
	if len(audits.records) < 3 {
		t.Fatalf("audit records = %#v, want bootstrap, login, logout", audits.records)
	}
}

func TestServiceRejectsDisabledAndExpiredSessionsAndRevokesOnPasswordReset(t *testing.T) {
	t.Parallel()

	service, users, sessions, _ := newTestService(t)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	service.now = func() time.Time { return now }
	admin, err := service.Bootstrap(context.Background(), "admin", "correct-horse-battery-staple", "local:1000", "bootstrap")
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := service.Login(context.Background(), "admin", "correct-horse-battery-staple", "127.0.0.1", "agent", "login")
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ResetPassword(context.Background(), admin.ID, "new-correct-horse-battery", "user:"+admin.ID, "reset"); err != nil {
		t.Fatalf("ResetPassword() returned an error: %v", err)
	}
	if _, err := service.AuthenticateSession(context.Background(), credentials.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("password-reset session error = %v", err)
	}
	newCredentials, err := service.Login(context.Background(), "admin", "new-correct-horse-battery", "127.0.0.1", "agent", "login")
	if err != nil {
		t.Fatalf("Login() after reset returned an error: %v", err)
	}
	if err := service.DisableUser(context.Background(), admin.ID, "user:"+admin.ID, "disable"); err != nil {
		t.Fatalf("DisableUser() returned an error: %v", err)
	}
	if users.users[admin.ID].Enabled || sessions.sessions[newCredentials.Principal.SessionID].RevokedAt.IsZero() {
		t.Fatalf("disabled user/session state = %#v %#v", users.users[admin.ID], sessions.sessions[newCredentials.Principal.SessionID])
	}
	if _, err := service.AuthenticateSession(context.Background(), newCredentials.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("disabled session error = %v", err)
	}

	reenabled := users.users[admin.ID]
	reenabled.Enabled = true
	users.users[admin.ID] = reenabled
	expired := sessions.sessions[newCredentials.Principal.SessionID]
	expired.RevokedAt = time.Time{}
	expired.ExpiresAt = now.Add(-time.Second)
	sessions.sessions[expired.ID] = expired
	if _, err := service.AuthenticateSession(context.Background(), newCredentials.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expired session error = %v", err)
	}
}

func TestAuthorizeEnforcesFixedRoles(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		principal  Principal
		permission Permission
		want       error
	}{
		{name: "viewer reads", principal: Principal{UserID: "viewer", Role: store.RoleViewer}, permission: PermissionRead},
		{name: "viewer cannot block", principal: Principal{UserID: "viewer", Role: store.RoleViewer}, permission: PermissionManageBlocks, want: ErrForbidden},
		{name: "operator blocks", principal: Principal{UserID: "operator", Role: store.RoleOperator}, permission: PermissionManageBlocks},
		{name: "operator allows", principal: Principal{UserID: "operator", Role: store.RoleOperator}, permission: PermissionManageAllowlists},
		{name: "operator cannot manage users", principal: Principal{UserID: "operator", Role: store.RoleOperator}, permission: PermissionManageUsers, want: ErrForbidden},
		{name: "operator cannot manage updates", principal: Principal{UserID: "operator", Role: store.RoleOperator}, permission: PermissionManageUpdates, want: ErrForbidden},
		{name: "viewer cannot manage updates", principal: Principal{UserID: "viewer", Role: store.RoleViewer}, permission: PermissionManageUpdates, want: ErrForbidden},
		{name: "admin manages users", principal: Principal{UserID: "admin", Role: store.RoleAdmin}, permission: PermissionManageUsers},
		{name: "admin manages updates", principal: Principal{UserID: "admin", Role: store.RoleAdmin}, permission: PermissionManageUpdates},
		{name: "admin authorizes plan", principal: Principal{UserID: "admin", Role: store.RoleAdmin}, permission: PermissionAuthorizeFirewall},
		{name: "missing principal", permission: PermissionRead, want: ErrUnauthenticated},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			err := Authorize(test.principal, test.permission)
			if !errors.Is(err, test.want) {
				t.Fatalf("Authorize() error = %v, want %v", err, test.want)
			}
		})
	}
}

func newTestService(t *testing.T) (*Service, *memoryUsers, *memorySessions, *memoryAudit) {
	t.Helper()
	users := &memoryUsers{users: make(map[string]store.User)}
	sessions := &memorySessions{sessions: make(map[string]store.Session)}
	users.sessions = sessions
	audits := &memoryAudit{}
	users.audit = audits
	sessions.audit = audits
	service, err := NewService(users, sessions, audits)
	if err != nil {
		t.Fatal(err)
	}
	sequence := 0
	service.newID = func() (string, error) {
		sequence++
		return "id-" + string(rune('a'+sequence)), nil
	}
	service.newToken = func() (string, error) {
		sequence++
		return "token-" + string(rune('a'+sequence)), nil
	}
	return service, users, sessions, audits
}

type memoryUsers struct {
	users    map[string]store.User
	sessions *memorySessions
	audit    *memoryAudit
}

func (repository *memoryUsers) Count(context.Context) (int, error) { return len(repository.users), nil }
func (repository *memoryUsers) CreateInitialAdmin(_ context.Context, user store.User, audit store.AuditRecord) error {
	if len(repository.users) != 0 {
		return store.ErrConflict
	}
	repository.users[user.ID] = user
	repository.audit.records = append(repository.audit.records, audit)
	return nil
}
func (repository *memoryUsers) Create(_ context.Context, user store.User, audit store.AuditRecord) error {
	for _, existing := range repository.users {
		if existing.Username == user.Username {
			return store.ErrConflict
		}
	}
	repository.users[user.ID] = user
	repository.audit.records = append(repository.audit.records, audit)
	return nil
}
func (repository *memoryUsers) FindByUsername(_ context.Context, username string) (store.User, error) {
	for _, user := range repository.users {
		if user.Username == username {
			return user, nil
		}
	}
	return store.User{}, store.ErrNotFound
}
func (repository *memoryUsers) Get(_ context.Context, id string) (store.User, error) {
	user, exists := repository.users[id]
	if !exists {
		return store.User{}, store.ErrNotFound
	}
	return user, nil
}
func (repository *memoryUsers) List(context.Context) ([]store.User, error) { return nil, nil }
func (repository *memoryUsers) DisableAndRevoke(_ context.Context, id string, at time.Time, audit store.AuditRecord) error {
	user, exists := repository.users[id]
	if !exists || !user.Enabled {
		return store.ErrConflict
	}
	user.Enabled = false
	repository.users[id] = user
	for sessionID, session := range repository.sessions.sessions {
		if session.UserID == id && session.RevokedAt.IsZero() {
			session.RevokedAt = at
			repository.sessions.sessions[sessionID] = session
		}
	}
	repository.audit.records = append(repository.audit.records, audit)
	return nil
}
func (repository *memoryUsers) SetPasswordAndRevoke(_ context.Context, id, passwordHash string, at time.Time, audit store.AuditRecord) error {
	user, exists := repository.users[id]
	if !exists {
		return store.ErrNotFound
	}
	user.PasswordHash = passwordHash
	repository.users[id] = user
	for sessionID, session := range repository.sessions.sessions {
		if session.UserID == id && session.RevokedAt.IsZero() {
			session.RevokedAt = at
			repository.sessions.sessions[sessionID] = session
		}
	}
	repository.audit.records = append(repository.audit.records, audit)
	return nil
}

type memorySessions struct {
	sessions map[string]store.Session
	audit    *memoryAudit
}

func (repository *memorySessions) Create(_ context.Context, session store.Session, audit store.AuditRecord) error {
	repository.sessions[session.ID] = session
	repository.audit.records = append(repository.audit.records, audit)
	return nil
}
func (repository *memorySessions) FindActiveByTokenHash(_ context.Context, hash string, at time.Time) (store.SessionIdentity, error) {
	for _, session := range repository.sessions {
		if session.TokenHash == hash && session.RevokedAt.IsZero() && session.ExpiresAt.After(at) {
			return store.SessionIdentity{Session: session, User: store.User{ID: session.UserID, Username: "admin", Role: store.RoleAdmin, Enabled: true}}, nil
		}
	}
	return store.SessionIdentity{}, store.ErrNotFound
}
func (repository *memorySessions) FindActiveByID(_ context.Context, id string, at time.Time) (store.SessionIdentity, error) {
	session, exists := repository.sessions[id]
	if !exists || !session.RevokedAt.IsZero() || !session.ExpiresAt.After(at) {
		return store.SessionIdentity{}, store.ErrNotFound
	}
	return store.SessionIdentity{Session: session, User: store.User{ID: session.UserID, Username: "admin", Role: store.RoleAdmin, Enabled: true}}, nil
}
func (repository *memorySessions) Touch(_ context.Context, id string, at time.Time) error {
	session := repository.sessions[id]
	session.LastSeenAt = at
	repository.sessions[id] = session
	return nil
}
func (repository *memorySessions) Revoke(_ context.Context, id string, at time.Time, audit store.AuditRecord) error {
	session, exists := repository.sessions[id]
	if !exists || !session.RevokedAt.IsZero() {
		return store.ErrNotFound
	}
	session.RevokedAt = at
	repository.sessions[id] = session
	repository.audit.records = append(repository.audit.records, audit)
	return nil
}

type memoryAudit struct{ records []store.AuditRecord }

func (repository *memoryAudit) Record(_ context.Context, audit store.AuditRecord) error {
	repository.records = append(repository.records, audit)
	return nil
}

func contains(value, part string) bool {
	for index := 0; index+len(part) <= len(value); index++ {
		if value[index:index+len(part)] == part {
			return true
		}
	}
	return false
}
