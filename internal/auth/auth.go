// Package auth owns local account authentication, roles, and hashed browser sessions.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/store"
	"golang.org/x/crypto/argon2"
)

const (
	minimumPasswordLength = 12
	maximumPasswordLength = 256
	minimumUsernameLength = 3
	maximumUsernameLength = 64
	sessionTokenBytes     = 32
	sessionLifetime       = 12 * time.Hour

	argonVersion = 19
	argonMemory  = 64 * 1024
	argonTime    = 3
	argonThreads = 1
	argonKeyLen  = 32
	saltLength   = 16
)

var (
	// ErrInvalidCredentials avoids revealing whether an account exists, is disabled, or has a wrong password.
	ErrInvalidCredentials = errors.New("invalid credentials")
	// ErrUnauthenticated indicates a missing, expired, revoked, or disabled browser session.
	ErrUnauthenticated = errors.New("authentication is required")
	// ErrForbidden indicates an authenticated role without the requested server-side permission.
	ErrForbidden = errors.New("the authenticated role is not permitted for this operation")
	// ErrBootstrapComplete prevents a second initial administrator.
	ErrBootstrapComplete = errors.New("an initial administrator already exists")
	// ErrInvalidUsername identifies an unsafe local account name.
	ErrInvalidUsername = errors.New("username is invalid")
	// ErrInvalidPassword identifies a password outside safety bounds.
	ErrInvalidPassword = errors.New("password is invalid")
	// ErrInvalidRole identifies an unsupported fixed v1 role.
	ErrInvalidRole = errors.New("role is invalid")
	// ErrInvalidCSRF indicates a missing or mismatched state-change CSRF value.
	ErrInvalidCSRF = errors.New("csrf validation failed")
)

// Permission identifies a server-side operation protected by the fixed roles.
type Permission string

const (
	PermissionRead              Permission = "read"
	PermissionManageBlocks      Permission = "manage_blocks"
	PermissionManageAllowlists  Permission = "manage_allowlists"
	PermissionManageUsers       Permission = "manage_users"
	PermissionAuthorizeFirewall Permission = "authorize_firewall"
	PermissionManageMode        Permission = "manage_mode"
	PermissionManageUpdates     Permission = "manage_updates"
	PermissionManageSettings    Permission = "manage_settings"
	PermissionRestartService    Permission = "restart_service"
)

// Principal is a verified user and optional session identity suitable for downstream authorization/audit.
type Principal struct {
	UserID    string
	Username  string
	Role      string
	SessionID string
}

// SessionCredentials returns raw opaque values exactly once to the HTTP adapter.
type SessionCredentials struct {
	Token     string
	CSRFToken string
	ExpiresAt time.Time
	Principal Principal
}

// Service owns authentication and user lifecycle logic without binding it to HTTP or Unix-socket transports.
type Service struct {
	users    store.UserRepository
	sessions store.SessionRepository
	audit    store.AuditWriter
	now      func() time.Time
	newID    func() (string, error)
	newToken func() (string, error)
}

// NewService validates daemon-owned authentication dependencies.
func NewService(users store.UserRepository, sessions store.SessionRepository, audit store.AuditWriter) (*Service, error) {
	if users == nil || sessions == nil || audit == nil {
		return nil, errors.New("authentication repositories are required")
	}
	return &Service{
		users:    users,
		sessions: sessions,
		audit:    audit,
		now:      func() time.Time { return time.Now().UTC() },
		newID:    opaqueToken,
		newToken: opaqueToken,
	}, nil
}

// Bootstrap creates the sole first local administrator when no accounts exist.
func (service *Service) Bootstrap(ctx context.Context, username, password string, actor string, requestID string) (store.User, error) {
	return service.createInitialAdmin(ctx, username, password, actor, requestID)
}

func (service *Service) createInitialAdmin(ctx context.Context, username, password, actor, requestID string) (store.User, error) {
	username, err := validateUsername(username)
	if err != nil {
		return store.User{}, err
	}
	if err := validatePassword(password); err != nil {
		return store.User{}, err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return store.User{}, err
	}
	id, err := service.newID()
	if err != nil {
		return store.User{}, fmt.Errorf("create user identifier: %w", err)
	}
	now := service.now().UTC()
	user := store.User{ID: id, Username: username, PasswordHash: hash, Role: store.RoleAdmin, Enabled: true, CreatedAt: now, UpdatedAt: now}
	audit, err := service.newAudit(now, actor, "user.bootstrap", "user", id, username, requestID)
	if err != nil {
		return store.User{}, err
	}
	if err := service.users.CreateInitialAdmin(ctx, user, audit); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return store.User{}, ErrBootstrapComplete
		}
		return store.User{}, err
	}
	user.PasswordHash = ""
	return user, nil
}

// CreateUser creates one local account after the caller has passed an admin authorization check.
func (service *Service) CreateUser(ctx context.Context, username, password, role, actor, requestID string) (store.User, error) {
	return service.createUser(ctx, username, password, role, actor, requestID, "user.create")
}

func (service *Service) createUser(ctx context.Context, username, password, role, actor, requestID, operation string) (store.User, error) {
	username, err := validateUsername(username)
	if err != nil {
		return store.User{}, err
	}
	if err := validatePassword(password); err != nil {
		return store.User{}, err
	}
	if !validRole(role) {
		return store.User{}, ErrInvalidRole
	}
	hash, err := HashPassword(password)
	if err != nil {
		return store.User{}, err
	}
	id, err := service.newID()
	if err != nil {
		return store.User{}, fmt.Errorf("create user identifier: %w", err)
	}
	now := service.now().UTC()
	user := store.User{ID: id, Username: username, PasswordHash: hash, Role: role, Enabled: true, CreatedAt: now, UpdatedAt: now}
	audit, err := service.newAudit(now, actor, operation, "user", id, username, requestID)
	if err != nil {
		return store.User{}, err
	}
	if err := service.users.Create(ctx, user, audit); err != nil {
		return store.User{}, err
	}
	user.PasswordHash = ""
	return user, nil
}

// ListUsers returns safe account summaries without password hashes.
func (service *Service) ListUsers(ctx context.Context) ([]store.User, error) {
	return service.users.List(ctx)
}

// DisableUser disables an account and revokes all of its sessions.
func (service *Service) DisableUser(ctx context.Context, id, actor, requestID string) error {
	now := service.now().UTC()
	audit, err := service.newAudit(now, actor, "user.disable", "user", id, "account disabled", requestID)
	if err != nil {
		return err
	}
	return service.users.DisableAndRevoke(ctx, id, now, audit)
}

// ResetPassword stores a new Argon2id hash and revokes all existing sessions for the account.
func (service *Service) ResetPassword(ctx context.Context, id, password, actor, requestID string) error {
	if err := validatePassword(password); err != nil {
		return err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	now := service.now().UTC()
	audit, err := service.newAudit(now, actor, "user.password_reset", "user", id, "password reset", requestID)
	if err != nil {
		return err
	}
	return service.users.SetPasswordAndRevoke(ctx, id, hash, now, audit)
}

// Login verifies credentials and issues independent opaque session and CSRF values.
func (service *Service) Login(ctx context.Context, username, password, remoteAddr, userAgent, requestID string) (SessionCredentials, error) {
	now := service.now().UTC()
	username, usernameErr := validateUsername(username)
	if usernameErr != nil {
		if err := service.recordLoginFailure(ctx, now, requestID); err != nil {
			return SessionCredentials{}, err
		}
		return SessionCredentials{}, ErrInvalidCredentials
	}
	user, err := service.users.FindByUsername(ctx, username)
	if err != nil || !user.Enabled || VerifyPassword(user.PasswordHash, password) != nil {
		if auditErr := service.recordLoginFailure(ctx, now, requestID); auditErr != nil {
			return SessionCredentials{}, auditErr
		}
		return SessionCredentials{}, ErrInvalidCredentials
	}
	token, err := service.newToken()
	if err != nil {
		return SessionCredentials{}, fmt.Errorf("generate session token: %w", err)
	}
	csrfToken, err := service.newToken()
	if err != nil {
		return SessionCredentials{}, fmt.Errorf("generate csrf token: %w", err)
	}
	id, err := service.newID()
	if err != nil {
		return SessionCredentials{}, fmt.Errorf("create session identifier: %w", err)
	}
	principal := Principal{UserID: user.ID, Username: user.Username, Role: user.Role, SessionID: id}
	audit, err := service.newAudit(now, "user:"+user.ID, "auth.login.success", "user", user.ID, "successful local account login", requestID)
	if err != nil {
		return SessionCredentials{}, err
	}
	session := store.Session{
		ID:         id,
		UserID:     user.ID,
		TokenHash:  hashOpaque(token),
		CSRFHash:   hashOpaque(csrfToken),
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(sessionLifetime),
		UserAgent:  truncate(userAgent, 256),
		RemoteAddr: truncate(remoteAddr, 128),
	}
	if err := service.sessions.Create(ctx, session, audit); err != nil {
		return SessionCredentials{}, err
	}
	return SessionCredentials{Token: token, CSRFToken: csrfToken, ExpiresAt: session.ExpiresAt, Principal: principal}, nil
}

// AuthenticateSession verifies a session token, account status, expiry, and role.
func (service *Service) AuthenticateSession(ctx context.Context, token string) (Principal, error) {
	if token == "" || len(token) > 512 {
		return Principal{}, ErrUnauthenticated
	}
	now := service.now().UTC()
	identity, err := service.sessions.FindActiveByTokenHash(ctx, hashOpaque(token), now)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Principal{}, ErrUnauthenticated
		}
		return Principal{}, fmt.Errorf("authenticate browser session: %w", err)
	}
	if err := service.sessions.Touch(ctx, identity.Session.ID, now); err != nil {
		return Principal{}, fmt.Errorf("update browser session activity: %w", err)
	}
	return Principal{UserID: identity.User.ID, Username: identity.User.Username, Role: identity.User.Role, SessionID: identity.Session.ID}, nil
}

// ValidateCSRF verifies one browser state-change request against the hash associated with its session.
func (service *Service) ValidateCSRF(ctx context.Context, sessionID, token string) error {
	if sessionID == "" || token == "" || len(token) > 512 {
		return ErrInvalidCSRF
	}
	identity, err := service.sessions.FindActiveByID(ctx, sessionID, service.now().UTC())
	if err != nil {
		return ErrInvalidCSRF
	}
	if subtle.ConstantTimeCompare([]byte(identity.Session.CSRFHash), []byte(hashOpaque(token))) != 1 {
		return ErrInvalidCSRF
	}
	return nil
}

// Logout revokes a browser session and audits the outcome.
func (service *Service) Logout(ctx context.Context, principal Principal, requestID string) error {
	if principal.SessionID == "" {
		return ErrUnauthenticated
	}
	now := service.now().UTC()
	audit, err := service.newAudit(now, "user:"+principal.UserID, "auth.logout", "session", principal.SessionID, "session logout", requestID)
	if err != nil {
		return err
	}
	return service.sessions.Revoke(ctx, principal.SessionID, now, audit)
}

// Authorize enforces a role for every protected application operation.
func Authorize(principal Principal, permission Permission) error {
	if principal.UserID == "" || !validRole(principal.Role) {
		return ErrUnauthenticated
	}
	switch permission {
	case PermissionRead:
		return nil
	case PermissionManageBlocks, PermissionManageAllowlists:
		if principal.Role == store.RoleAdmin || principal.Role == store.RoleOperator {
			return nil
		}
	case PermissionManageUsers, PermissionAuthorizeFirewall, PermissionManageMode, PermissionManageUpdates, PermissionManageSettings, PermissionRestartService:
		if principal.Role == store.RoleAdmin {
			return nil
		}
	}
	return ErrForbidden
}

// HashPassword returns an encoded Argon2id hash with the project parameters and a unique random salt.
func HashPassword(password string) (string, error) {
	if err := validatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argonVersion, argonMemory, argonTime, argonThreads, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword compares an encoded Argon2id hash against a supplied password.
func VerifyPassword(encoded, password string) error {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return ErrInvalidCredentials
	}
	var memory uint32
	var iterations uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &threads); err != nil || memory != argonMemory || iterations != argonTime || threads != argonThreads {
		return ErrInvalidCredentials
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) != saltLength {
		return ErrInvalidCredentials
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) != argonKeyLen {
		return ErrInvalidCredentials
	}
	actual := argon2.IDKey([]byte(password), salt, iterations, memory, threads, uint32(len(expected)))
	if subtle.ConstantTimeCompare(actual, expected) != 1 {
		return ErrInvalidCredentials
	}
	return nil
}

func (service *Service) recordLoginFailure(ctx context.Context, at time.Time, requestID string) error {
	audit, err := service.newAudit(at, "anonymous", "auth.login.failure", "user", "", "invalid credentials", requestID)
	if err != nil {
		return err
	}
	if err := service.audit.Record(ctx, audit); err != nil {
		return fmt.Errorf("record login failure: %w", err)
	}
	return nil
}

func (service *Service) newAudit(at time.Time, actor, operation, targetType, targetID, reason, requestID string) (store.AuditRecord, error) {
	id, err := service.newID()
	if err != nil {
		return store.AuditRecord{}, fmt.Errorf("create audit identifier: %w", err)
	}
	return store.AuditRecord{ID: id, OccurredAt: at, Actor: actor, Operation: operation, TargetType: targetType, TargetID: targetID, Reason: reason, RequestID: requestID}, nil
}

func validateUsername(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) < minimumUsernameLength || len(value) > maximumUsernameLength {
		return "", ErrInvalidUsername
	}
	for index, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || (index > 0 && (character == '.' || character == '_' || character == '-')) {
			continue
		}
		return "", ErrInvalidUsername
	}
	return value, nil
}

func validatePassword(value string) error {
	if len(value) < minimumPasswordLength || len(value) > maximumPasswordLength {
		return ErrInvalidPassword
	}
	return nil
}

func validRole(role string) bool {
	return role == store.RoleAdmin || role == store.RoleOperator || role == store.RoleViewer
}

func hashOpaque(value string) string {
	digest := sha256.Sum256([]byte(value))
	return base64.RawStdEncoding.EncodeToString(digest[:])
}

func opaqueToken() (string, error) {
	value := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func truncate(value string, maximum int) string {
	if len(value) <= maximum {
		return value
	}
	return value[:maximum]
}
