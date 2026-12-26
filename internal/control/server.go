package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nginx-guard/nginx-guard/internal/app"
	"github.com/nginx-guard/nginx-guard/internal/auth"
	"github.com/nginx-guard/nginx-guard/internal/firewall"
	"github.com/nginx-guard/nginx-guard/internal/metrics"
	"github.com/nginx-guard/nginx-guard/internal/mitigation"
	"github.com/nginx-guard/nginx-guard/internal/store"
	"golang.org/x/sys/unix"
)

// ReadService defines the read-only application services used by the control API.
type ReadService interface {
	Status(context.Context) (app.Status, error)
	Sources(context.Context) ([]app.SourceStatus, error)
	Events(context.Context, app.EventFilter) ([]app.EventSummary, error)
	PolicyStatus(context.Context) (app.PolicyStatus, error)
	Decisions(context.Context, app.DecisionFilter) ([]app.DecisionSummary, error)
	Diagnostics(context.Context) (app.Diagnostics, error)
	FirewallStatus(context.Context) firewall.Status
	FirewallPlan(context.Context) firewall.PlanResult
}

type readinessService interface {
	Readiness(context.Context) metrics.Readiness
}

type automaticPlanService interface {
	AutomaticPlan(context.Context, int) (app.AutomaticPlan, error)
}

type reconciliationService interface {
	Reconciliation(context.Context) app.ReconciliationStatus
}

type reconciliationMutationService interface {
	ReconcileNow(context.Context) (app.ReconciliationStatus, error)
}

type modeService interface {
	ModePreview(context.Context, string) (app.ModePreview, error)
}

type auditService interface {
	Audit(context.Context, app.AuditFilter) ([]app.AuditRecord, error)
}

// MutationService defines daemon-owned operations exposed through typed local routes.
type MutationService interface {
	BootstrapAdmin(context.Context, string, string, string, string) (app.User, error)
	CreateUser(context.Context, string, string, string, string, string) (app.User, error)
	Users(context.Context) ([]app.User, error)
	DisableUser(context.Context, string, string, string) error
	ResetUserPassword(context.Context, string, string, string, string) error
	Login(context.Context, string, string, string, string, string) (auth.SessionCredentials, error)
	BrowserPrincipal(context.Context, string) (auth.Principal, error)
	ValidateBrowserCSRF(context.Context, string, string) error
	Logout(context.Context, auth.Principal, string) error
	AuthorizeFirewallPlan(context.Context, mitigation.Actor, string) (string, error)
	ProvisionFirewallFoundation(context.Context, mitigation.Actor, string, string) error
	EmergencyDisableFirewall(context.Context, mitigation.Actor, string) error
	AddBlock(context.Context, mitigation.AddRequest) (app.Block, error)
	RemoveBlock(context.Context, mitigation.RemoveRequest) (app.Block, error)
	Blocks(context.Context, app.BlockFilter) ([]app.Block, error)
	AddAllow(context.Context, mitigation.AllowRequest) (app.AllowEntry, error)
	RemoveAllow(context.Context, mitigation.AllowRequest) error
	Allows(context.Context) ([]app.AllowEntry, error)
}

type automaticRollbackService interface {
	RollbackAutomatic(context.Context, mitigation.Actor, string) ([]app.Block, error)
}

type modeMutationService interface {
	SetMode(context.Context, string, mitigation.Actor, string) (app.ModePreview, error)
}

type browserService interface {
	BrowserPrincipal(context.Context, string) (auth.Principal, error)
	ValidateBrowserCSRF(context.Context, string, string) error
}

type updateStatusService interface {
	UpdateStatus(context.Context) (app.UpdateStatus, error)
}

type updateMutationService interface {
	CheckUpdate(context.Context, mitigation.Actor, string) (app.UpdateAvailability, error)
	DownloadUpdate(context.Context, mitigation.Actor, string, io.Reader) (app.UpdateDownloadResult, error)
}

type updateApplyService interface {
	ApplyUpdate(context.Context, mitigation.Actor, string, bool) (app.UpdateApplyResult, error)
}

type updateRollbackService interface {
	RollbackUpdate(context.Context, mitigation.Actor, string, bool) (app.UpdateRollbackResult, error)
}

type updateAutoService interface {
	AutoUpdate(context.Context, mitigation.Actor, string, bool) (app.UpdateAutoResult, error)
}

type updateSourceService interface {
	SourceBuild(context.Context, mitigation.Actor, string, bool) (app.UpdateAutoResult, error)
}

type settingsService interface {
	RuntimeSettings(context.Context) (app.RuntimeSettingsView, error)
}

type settingsMutationService interface {
	UpdateRuntimeSettings(context.Context, app.RuntimeSettingsUpdate, mitigation.Actor, string) (app.RuntimeSettingsView, error)
}

type aiTestService interface {
	TestAIConnection(context.Context, mitigation.Actor, string) (app.AITestResult, error)
}

type restartService interface {
	RequestRestart(context.Context, mitigation.Actor, string, bool) error
}

// PeerPolicy restricts privileged local control to explicit Unix peer UIDs.
type PeerPolicy struct {
	ControlUIDs []int
	WebUIDs     []int
}

type peer struct {
	UID int
	PID int
}

type peerContextKey struct{}

// Server serves the versioned daemon control API on a Unix domain socket.
type Server struct {
	socketPath string
	listener   net.Listener
	httpServer *http.Server
}

// NewServer starts a read-only control server. The caller must call Shutdown.
func NewServer(socketPath string, service ReadService, policies ...PeerPolicy) (*Server, error) {
	if err := prepareSocketPath(socketPath); err != nil {
		return nil, err
	}

	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen on control socket %q: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o660); err != nil {
		listener.Close()
		return nil, fmt.Errorf("set control socket permissions: %w", err)
	}

	policy := PeerPolicy{}
	if len(policies) > 0 {
		policy = policies[0]
	}
	return &Server{
		socketPath: socketPath,
		listener:   listener,
		httpServer: &http.Server{
			Handler: newHandler(service, policy),
			ConnContext: func(ctx context.Context, connection net.Conn) context.Context {
				value, err := peerForConnection(connection)
				if err != nil {
					return ctx
				}
				return context.WithValue(ctx, peerContextKey{}, value)
			},
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    8 << 10,
		},
	}, nil
}

// Serve blocks until Shutdown closes the control server or it encounters an error.
func (server *Server) Serve() error {
	err := server.httpServer.Serve(server.listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("serve control API: %w", err)
}

// Shutdown stops accepting requests and removes only the socket created by this server.
func (server *Server) Shutdown(ctx context.Context) error {
	shutdownError := server.httpServer.Shutdown(ctx)
	removeError := removeSocket(server.socketPath)
	return errors.Join(shutdownError, removeError)
}

func newHandler(service ReadService, policies ...PeerPolicy) http.Handler {
	policy := PeerPolicy{}
	if len(policies) > 0 {
		policy = policies[0]
	}
	mux := http.NewServeMux()
	mux.HandleFunc(statusPath, getOnly(func(request *http.Request) (any, error) {
		status, err := service.Status(request.Context())
		return StatusResponse{Status: status}, err
	}))
	mux.HandleFunc(sourcesPath, getOnly(func(request *http.Request) (any, error) {
		sources, err := service.Sources(request.Context())
		return SourcesResponse{Sources: sources}, err
	}))
	mux.HandleFunc(eventsPath, getOnly(func(request *http.Request) (any, error) {
		filter, err := parseEventFilter(request)
		if err != nil {
			return nil, err
		}
		events, err := service.Events(request.Context(), filter)
		return EventsResponse{Events: events}, err
	}))
	mux.HandleFunc(policyPath, getOnly(func(request *http.Request) (any, error) {
		status, err := service.PolicyStatus(request.Context())
		return PolicyResponse{Policy: status}, err
	}))
	mux.HandleFunc(modePath, func(writer http.ResponseWriter, request *http.Request) {
		modeReader, ok := service.(modeService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		if request.Method == http.MethodGet {
			requested := request.URL.Query().Get("mode")
			if requested == "" {
				status, statusErr := service.Status(request.Context())
				if statusErr != nil {
					writeOperationError(writer, statusErr)
					return
				}
				requested = status.Mode
			}
			preview, err := modeReader.ModePreview(request.Context(), requested)
			if err != nil {
				writeOperationError(writer, err)
				return
			}
			writeJSON(writer, http.StatusOK, ModePreviewResponse{Preview: preview})
			return
		}
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		modeWriter, ok := service.(modeMutationService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		mutation, ok := service.(MutationService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		actor, err := authorizeMutation(request, mutation, policy, auth.PermissionManageMode)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		var body ModeChangeRequest
		if err := decodeJSON(request, &body); err != nil {
			writeOperationError(writer, err)
			return
		}
		preview, err := modeWriter.SetMode(request.Context(), body.Mode, actor, requestID(request))
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, ModePreviewResponse{Preview: preview})
	})
	mux.HandleFunc(auditPath, getOnly(func(request *http.Request) (any, error) {
		reader, ok := service.(auditService)
		if !ok {
			return nil, &apiError{status: http.StatusServiceUnavailable, code: "service_unavailable"}
		}
		mutation, ok := service.(MutationService)
		if !ok {
			return nil, &apiError{status: http.StatusServiceUnavailable, code: "service_unavailable"}
		}
		if _, err := authorizeRead(request, mutation, policy); err != nil {
			return nil, err
		}
		limit := 100
		if value := request.URL.Query().Get("limit"); value != "" {
			parsed, parseErr := strconv.Atoi(value)
			if parseErr != nil || parsed < 1 || parsed > 500 {
				return nil, &requestError{err: errors.New("audit limit must be between 1 and 500")}
			}
			limit = parsed
		}
		records, err := reader.Audit(request.Context(), app.AuditFilter{Operation: request.URL.Query().Get("operation"), TargetType: request.URL.Query().Get("target_type"), Limit: limit})
		if err != nil {
			return nil, err
		}
		return AuditResponse{Records: records}, nil
	}))
	mux.HandleFunc(decisionsPath, getOnly(func(request *http.Request) (any, error) {
		filter, err := parseDecisionFilter(request)
		if err != nil {
			return nil, err
		}
		decisions, err := service.Decisions(request.Context(), filter)
		return DecisionsResponse{Decisions: decisions}, err
	}))
	mux.HandleFunc(doctorPath, getOnly(func(request *http.Request) (any, error) {
		diagnostics, err := service.Diagnostics(request.Context())
		return DiagnosticsResponse{Diagnostics: diagnostics}, err
	}))
	mux.HandleFunc(readinessPath, func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is supported")
			return
		}
		reader, ok := service.(readinessService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		writeJSON(writer, http.StatusOK, ReadinessResponse{Readiness: reader.Readiness(request.Context())})
	})
	mux.HandleFunc(firewallPath+"/status", getOnly(func(request *http.Request) (any, error) {
		return FirewallStatusResponse{Firewall: service.FirewallStatus(request.Context())}, nil
	}))
	mux.HandleFunc(firewallPath+"/plan", getOnly(func(request *http.Request) (any, error) {
		result := service.FirewallPlan(request.Context())
		fingerprint, err := result.Plan.Fingerprint()
		if err != nil {
			return nil, err
		}
		return FirewallPlanResponse{Result: result, PlanFingerprint: fingerprint}, nil
	}))
	mux.HandleFunc(automaticPath, getOnly(func(request *http.Request) (any, error) {
		planner, ok := service.(automaticPlanService)
		if !ok {
			return nil, &apiError{status: http.StatusServiceUnavailable, code: "service_unavailable"}
		}
		limit := 50
		if value := request.URL.Query().Get("limit"); value != "" {
			parsed, err := strconv.Atoi(value)
			if err != nil || parsed < 1 || parsed > 100 {
				return nil, &requestError{err: errors.New("automatic plan limit must be between 1 and 100")}
			}
			limit = parsed
		}
		plan, err := planner.AutomaticPlan(request.Context(), limit)
		return AutomaticPlanResponse{Plan: plan}, err
	}))
	mux.HandleFunc(reconcilePath, func(writer http.ResponseWriter, request *http.Request) {
		switch request.Method {
		case http.MethodGet:
			reconciler, ok := service.(reconciliationService)
			if !ok {
				writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
				return
			}
			writeJSON(writer, http.StatusOK, struct {
				Reconciliation app.ReconciliationStatus `json:"reconciliation"`
			}{Reconciliation: reconciler.Reconciliation(request.Context())})
		case http.MethodPost:
			reconciler, ok := service.(reconciliationMutationService)
			if !ok {
				writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
				return
			}
			mutation, ok := service.(MutationService)
			if !ok {
				writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
				return
			}
			if _, err := authorizeMutation(request, mutation, policy, auth.PermissionAuthorizeFirewall); err != nil {
				writeOperationError(writer, err)
				return
			}
			value, err := reconciler.ReconcileNow(request.Context())
			if err != nil {
				writeOperationError(writer, err)
				return
			}
			writeJSON(writer, http.StatusOK, struct {
				Reconciliation app.ReconciliationStatus `json:"reconciliation"`
			}{Reconciliation: value})
		default:
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
		}
	})
	if mutations, ok := service.(MutationService); ok {
		registerMutationRoutes(mux, mutations, policy)
	}
	registerUpdateRoutes(mux, service, policy)
	registerSettingsRoutes(mux, service, policy)
	return mux
}

func parseDecisionFilter(request *http.Request) (app.DecisionFilter, error) {
	query := request.URL.Query()
	filter := app.DecisionFilter{
		SourceID: query.Get("source"),
		ClientIP: query.Get("client_ip"),
		VHost:    query.Get("vhost"),
		Action:   query.Get("action"),
		Limit:    100,
	}
	if limit := query.Get("limit"); limit != "" {
		parsed, err := strconv.Atoi(limit)
		if err != nil || parsed < 1 || parsed > 500 {
			return app.DecisionFilter{}, &requestError{err: errors.New("decision limit must be between 1 and 500")}
		}
		filter.Limit = parsed
	}
	if filter.ClientIP != "" {
		if _, err := netip.ParseAddr(filter.ClientIP); err != nil {
			return app.DecisionFilter{}, &requestError{err: errors.New("client_ip must be a valid IP address")}
		}
	}
	if filter.VHost != "" && (len(filter.VHost) > 253 || strings.ContainsAny(filter.VHost, "\r\n\x00")) {
		return app.DecisionFilter{}, &requestError{err: errors.New("vhost is invalid")}
	}
	if filter.Action != "" && filter.Action != "allow" && filter.Action != "observe" && filter.Action != "recommend_block" {
		return app.DecisionFilter{}, &requestError{err: errors.New("action is invalid")}
	}
	return filter, nil
}

func parseEventFilter(request *http.Request) (app.EventFilter, error) {
	filter := app.EventFilter{SourceID: request.URL.Query().Get("source"), Limit: 100}
	if limit := request.URL.Query().Get("limit"); limit != "" {
		parsed, err := strconv.Atoi(limit)
		if err != nil || parsed < 1 || parsed > 500 {
			return app.EventFilter{}, &requestError{err: errors.New("event limit must be between 1 and 500")}
		}
		filter.Limit = parsed
	}
	return filter, nil
}

type requestError struct {
	err error
}

type apiError struct {
	status int
	code   string
}

func (errorValue *apiError) Error() string {
	return errorValue.code
}

func (errorValue *requestError) Error() string {
	return errorValue.err.Error()
}

func (errorValue *requestError) Unwrap() error {
	return errorValue.err
}

func getOnly(operation func(*http.Request) (any, error)) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is supported")
			return
		}
		response, err := operation(request)
		if err != nil {
			var APIError *apiError
			if errors.As(err, &APIError) {
				writeError(writer, APIError.status, APIError.code, stableMessage(APIError.code))
				return
			}
			var invalidRequest *requestError
			if errors.As(err, &invalidRequest) {
				writeError(writer, http.StatusBadRequest, "invalid_request", "the request is not valid")
				return
			}
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", "the daemon cannot complete this request")
			return
		}
		writeJSON(writer, http.StatusOK, response)
	}
}

func registerMutationRoutes(mux *http.ServeMux, service MutationService, policy PeerPolicy) {
	mux.HandleFunc(blocksPath, func(writer http.ResponseWriter, request *http.Request) {
		switch request.Method {
		case http.MethodGet:
			if _, err := authorizeRead(request, service, policy); err != nil {
				writeOperationError(writer, err)
				return
			}
			filter, err := parseBlockFilter(request)
			if err == nil {
				blocks, serviceErr := service.Blocks(request.Context(), filter)
				if serviceErr != nil {
					err = serviceErr
				} else {
					writeJSON(writer, http.StatusOK, BlocksResponse{Blocks: blocks})
					return
				}
			}
			writeOperationError(writer, err)
		case http.MethodPost:
			actor, err := authorizeMutation(request, service, policy, auth.PermissionManageBlocks)
			if err != nil {
				writeOperationError(writer, err)
				return
			}
			var body BlockAddRequest
			if err := decodeJSON(request, &body); err != nil {
				writeOperationError(writer, err)
				return
			}
			block, err := service.AddBlock(request.Context(), mitigation.AddRequest{Target: body.Target, Duration: time.Duration(body.DurationMS) * time.Millisecond, Reason: body.Reason, Actor: actor, RequestID: requestID(request)})
			if err != nil {
				writeOperationError(writer, err)
				return
			}
			writeJSON(writer, http.StatusCreated, BlockResponse{Block: block})
		case http.MethodDelete:
			actor, err := authorizeMutation(request, service, policy, auth.PermissionManageBlocks)
			if err != nil {
				writeOperationError(writer, err)
				return
			}
			var body BlockRemoveRequest
			if err := decodeJSON(request, &body); err != nil {
				writeOperationError(writer, err)
				return
			}
			block, err := service.RemoveBlock(request.Context(), mitigation.RemoveRequest{Target: body.Target, Reason: body.Reason, Actor: actor, RequestID: requestID(request)})
			if err != nil {
				writeOperationError(writer, err)
				return
			}
			writeJSON(writer, http.StatusOK, BlockResponse{Block: block})
		default:
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
		}
	})
	mux.HandleFunc(allowsPath, func(writer http.ResponseWriter, request *http.Request) {
		switch request.Method {
		case http.MethodGet:
			if _, err := authorizeRead(request, service, policy); err != nil {
				writeOperationError(writer, err)
				return
			}
			allows, err := service.Allows(request.Context())
			if err != nil {
				writeOperationError(writer, err)
				return
			}
			writeJSON(writer, http.StatusOK, AllowsResponse{Allows: allows})
		case http.MethodPost, http.MethodDelete:
			actor, err := authorizeMutation(request, service, policy, auth.PermissionManageAllowlists)
			if err != nil {
				writeOperationError(writer, err)
				return
			}
			var body AllowRequest
			if err := decodeJSON(request, &body); err != nil {
				writeOperationError(writer, err)
				return
			}
			requestValue := mitigation.AllowRequest{Target: body.Target, Reason: body.Reason, Actor: actor, RequestID: requestID(request)}
			if request.Method == http.MethodPost {
				entry, err := service.AddAllow(request.Context(), requestValue)
				if err != nil {
					writeOperationError(writer, err)
					return
				}
				writeJSON(writer, http.StatusCreated, AllowResponse{Allow: entry})
				return
			}
			if err := service.RemoveAllow(request.Context(), requestValue); err != nil {
				writeOperationError(writer, err)
				return
			}
			writeJSON(writer, http.StatusNoContent, nil)
		default:
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
		}
	})
	mux.HandleFunc(firewallPath+"/authorize", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		actor, err := authorizeMutation(request, service, policy, auth.PermissionAuthorizeFirewall)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		fingerprint, err := service.AuthorizeFirewallPlan(request.Context(), actor, requestID(request))
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, FirewallAuthorizationResponse{PlanFingerprint: fingerprint})
	})
	mux.HandleFunc(firewallPath+"/provision", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		actor, err := authorizeMutation(request, service, policy, auth.PermissionAuthorizeFirewall)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		var body FirewallProvisionRequest
		if err := decodeJSON(request, &body); err != nil {
			writeOperationError(writer, err)
			return
		}
		if err := service.ProvisionFirewallFoundation(request.Context(), actor, body.PlanFingerprint, requestID(request)); err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusNoContent, nil)
	})
	mux.HandleFunc(firewallPath+"/emergency-disable", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		actor, err := authorizeMutation(request, service, policy, auth.PermissionAuthorizeFirewall)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		if err := service.EmergencyDisableFirewall(request.Context(), actor, requestID(request)); err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusNoContent, nil)
	})
	mux.HandleFunc(automaticPath+"/rollback", func(writer http.ResponseWriter, request *http.Request) {
		rollbacker, ok := service.(automaticRollbackService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		actor, err := authorizeMutation(request, service, policy, auth.PermissionAuthorizeFirewall)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		blocks, err := rollbacker.RollbackAutomatic(request.Context(), actor, requestID(request))
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, RollbackResponse{Blocks: blocks})
	})
	registerUserRoutes(mux, service, policy)
	registerAuthRoutes(mux, service, policy)
}

func registerUserRoutes(mux *http.ServeMux, service MutationService, policy PeerPolicy) {
	mux.HandleFunc(usersPath+"/bootstrap", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		actor, err := authorizeDirectControlPeer(request, policy)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		var body UserBootstrapRequest
		if err := decodeJSON(request, &body); err != nil {
			writeOperationError(writer, err)
			return
		}
		user, err := service.BootstrapAdmin(request.Context(), body.Username, body.Password, actor.ID, requestID(request))
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusCreated, UserResponse{User: user})
	})
	mux.HandleFunc(usersPath, func(writer http.ResponseWriter, request *http.Request) {
		switch request.Method {
		case http.MethodGet:
			if _, err := authorizePermission(request, service, policy, auth.PermissionManageUsers, false); err != nil {
				writeOperationError(writer, err)
				return
			}
			users, err := service.Users(request.Context())
			if err != nil {
				writeOperationError(writer, err)
				return
			}
			writeJSON(writer, http.StatusOK, UsersResponse{Users: users})
		case http.MethodPost:
			actor, err := authorizeMutation(request, service, policy, auth.PermissionManageUsers)
			if err != nil {
				writeOperationError(writer, err)
				return
			}
			var body UserCreateRequest
			if err := decodeJSON(request, &body); err != nil {
				writeOperationError(writer, err)
				return
			}
			user, err := service.CreateUser(request.Context(), body.Username, body.Password, body.Role, actor.ID, requestID(request))
			if err != nil {
				writeOperationError(writer, err)
				return
			}
			writeJSON(writer, http.StatusCreated, UserResponse{User: user})
		default:
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
		}
	})
	mux.HandleFunc(usersPath+"/", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		actor, err := authorizeMutation(request, service, policy, auth.PermissionManageUsers)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		userID, operation, err := parseUserOperation(request.URL.Path)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		switch operation {
		case "disable":
			if err := service.DisableUser(request.Context(), userID, actor.ID, requestID(request)); err != nil {
				writeOperationError(writer, err)
				return
			}
			writeJSON(writer, http.StatusNoContent, nil)
		case "password":
			var body PasswordResetRequest
			if err := decodeJSON(request, &body); err != nil {
				writeOperationError(writer, err)
				return
			}
			if err := service.ResetUserPassword(request.Context(), userID, body.Password, actor.ID, requestID(request)); err != nil {
				writeOperationError(writer, err)
				return
			}
			writeJSON(writer, http.StatusNoContent, nil)
		}
	})
}

func registerAuthRoutes(mux *http.ServeMux, service MutationService, policy PeerPolicy) {
	mux.HandleFunc(authPath+"/login", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		if !isWebPeer(request, policy) {
			writeError(writer, http.StatusForbidden, "forbidden", stableMessage("forbidden"))
			return
		}
		var body LoginRequest
		if err := decodeJSON(request, &body); err != nil {
			writeOperationError(writer, err)
			return
		}
		credentials, err := service.Login(request.Context(), body.Username, body.Password, "", request.UserAgent(), requestID(request))
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, LoginResponse{Token: credentials.Token, CSRFToken: credentials.CSRFToken, ExpiresAt: credentials.ExpiresAt.Format(time.RFC3339), Principal: principalResponse(credentials.Principal)})
	})
	mux.HandleFunc(authPath+"/session", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		principal, err := browserPrincipal(request, service, policy)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, SessionResponse{Principal: principalResponse(principal)})
	})
	mux.HandleFunc(authPath+"/logout", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		principal, err := browserPrincipal(request, service, policy)
		if err == nil {
			err = service.ValidateBrowserCSRF(request.Context(), principal.SessionID, request.Header.Get(CSRFHeader))
		}
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		if err := service.Logout(request.Context(), principal, requestID(request)); err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusNoContent, nil)
	})
}

func registerUpdateRoutes(mux *http.ServeMux, service ReadService, policy PeerPolicy) {
	mux.HandleFunc(updatePath, func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		statusService, ok := service.(updateStatusService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		mutation, ok := service.(MutationService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		if _, err := authorizeRead(request, mutation, policy); err != nil {
			writeOperationError(writer, err)
			return
		}
		status, err := statusService.UpdateStatus(request.Context())
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, UpdateStatusResponse{Update: status})
	})
	mux.HandleFunc(updatePath+"/check", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		mutationService, ok := service.(updateMutationService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		mutation, ok := service.(MutationService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		actor, err := authorizeMutation(request, mutation, policy, auth.PermissionManageUpdates)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		availability, err := mutationService.CheckUpdate(request.Context(), actor, requestID(request))
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, UpdateAvailabilityResponse{Availability: availability})
	})
	mux.HandleFunc(updatePath+"/download", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		mutationService, ok := service.(updateMutationService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		mutation, ok := service.(MutationService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		actor, err := authorizeMutation(request, mutation, policy, auth.PermissionManageUpdates)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		result, err := mutationService.DownloadUpdate(request.Context(), actor, requestID(request), request.Body)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, UpdateDownloadResponse{Download: result})
	})
	mux.HandleFunc(updatePath+"/apply", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		applyService, ok := service.(updateApplyService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		mutation, ok := service.(MutationService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		actor, err := authorizeMutation(request, mutation, policy, auth.PermissionManageUpdates)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		var body UpdateApplyRequest
		if err := decodeJSON(request, &body); err != nil {
			writeOperationError(writer, err)
			return
		}
		if !body.Confirm {
			writeError(writer, http.StatusBadRequest, "confirmation_required", stableMessage("confirmation_required"))
			return
		}
		result, err := applyService.ApplyUpdate(request.Context(), actor, requestID(request), body.Confirm)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, UpdateApplyResponse{Apply: result})
	})
	mux.HandleFunc(updatePath+"/rollback", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		rollbackService, ok := service.(updateRollbackService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		mutation, ok := service.(MutationService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		actor, err := authorizeMutation(request, mutation, policy, auth.PermissionManageUpdates)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		var body UpdateRollbackRequest
		if err := decodeJSON(request, &body); err != nil {
			writeOperationError(writer, err)
			return
		}
		if !body.Confirm {
			writeError(writer, http.StatusBadRequest, "confirmation_required", stableMessage("confirmation_required"))
			return
		}
		result, err := rollbackService.RollbackUpdate(request.Context(), actor, requestID(request), body.Confirm)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, UpdateRollbackResponse{Rollback: result})
	})
	mux.HandleFunc(updatePath+"/auto", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		autoService, ok := service.(updateAutoService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		mutation, ok := service.(MutationService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		actor, err := authorizeMutation(request, mutation, policy, auth.PermissionManageUpdates)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		var body UpdateAutoRequest
		if err := decodeJSON(request, &body); err != nil {
			writeOperationError(writer, err)
			return
		}
		if !body.Confirm {
			writeError(writer, http.StatusBadRequest, "confirmation_required", stableMessage("confirmation_required"))
			return
		}
		result, err := autoService.AutoUpdate(request.Context(), actor, requestID(request), body.Confirm)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, UpdateAutoResponse{Auto: result})
	})
	mux.HandleFunc(updatePath+"/source", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		sourceService, ok := service.(updateSourceService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		mutation, ok := service.(MutationService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		actor, err := authorizeMutation(request, mutation, policy, auth.PermissionManageUpdates)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		var body UpdateSourceRequest
		if err := decodeJSON(request, &body); err != nil {
			writeOperationError(writer, err)
			return
		}
		if !body.Confirm {
			writeError(writer, http.StatusBadRequest, "confirmation_required", stableMessage("confirmation_required"))
			return
		}
		result, err := sourceService.SourceBuild(request.Context(), actor, requestID(request), body.Confirm)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, UpdateSourceResponse{Source: result})
	})
}

func registerSettingsRoutes(mux *http.ServeMux, service ReadService, policy PeerPolicy) {
	mux.HandleFunc(settingsPath, func(writer http.ResponseWriter, request *http.Request) {
		switch request.Method {
		case http.MethodGet:
			reader, ok := service.(settingsService)
			if !ok {
				writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
				return
			}
			mutation, ok := service.(MutationService)
			if !ok {
				writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
				return
			}
			if _, err := authorizeRead(request, mutation, policy); err != nil {
				writeOperationError(writer, err)
				return
			}
			view, err := reader.RuntimeSettings(request.Context())
			if err != nil {
				writeOperationError(writer, err)
				return
			}
			writeJSON(writer, http.StatusOK, RuntimeSettingsResponse{Settings: view})
		case http.MethodPost:
			writerService, ok := service.(settingsMutationService)
			if !ok {
				writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
				return
			}
			mutation, ok := service.(MutationService)
			if !ok {
				writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
				return
			}
			actor, err := authorizeMutation(request, mutation, policy, auth.PermissionManageSettings)
			if err != nil {
				writeOperationError(writer, err)
				return
			}
			var body RuntimeSettingsUpdateRequest
			if err := decodeJSON(request, &body); err != nil {
				writeOperationError(writer, err)
				return
			}
			update := app.RuntimeSettingsUpdate{
				NFTablesEnabled: body.NFTablesEnabled,
				Ingestion: app.IngestionSettingsView{
					QueueCapacity:  body.Ingestion.QueueCapacity,
					MaxRecordBytes: body.Ingestion.MaxRecordBytes,
					PollIntervalMS: body.Ingestion.PollIntervalMS,
					RecentEvents:   body.Ingestion.RecentEvents,
				},
				Sources: make([]app.SourceSettingsView, 0, len(body.Sources)),
				AI: app.AISettingsUpdate{
					Enabled:        body.AI.Enabled,
					BaseURL:        body.AI.BaseURL,
					Model:          body.AI.Model,
					APIKey:         body.AI.APIKey,
					ClearAPIKey:    body.AI.ClearAPIKey,
					TimeoutSeconds: body.AI.TimeoutSeconds,
					MaxTokens:      body.AI.MaxTokens,
					TriggerScore:   body.AI.TriggerScore,
				},
				Policy: policySettingsUpdateFromRequest(body.Policy),
			}
			for _, source := range body.Sources {
				update.Sources = append(update.Sources, app.SourceSettingsView{
					ID:           source.ID,
					Path:         source.Path,
					Enabled:      source.Enabled,
					Topology:     source.Topology,
					DefaultVHost: source.DefaultVHost,
				})
			}
			view, err := writerService.UpdateRuntimeSettings(request.Context(), update, actor, requestID(request))
			if err != nil {
				writeOperationError(writer, err)
				return
			}
			writeJSON(writer, http.StatusOK, RuntimeSettingsResponse{Settings: view})
		default:
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
		}
	})
	mux.HandleFunc(aiPath+"/test", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		tester, ok := service.(aiTestService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		mutation, ok := service.(MutationService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		actor, err := authorizeMutation(request, mutation, policy, auth.PermissionManageSettings)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		result, err := tester.TestAIConnection(request.Context(), actor, requestID(request))
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, AITestResponse{Result: result})
	})
	mux.HandleFunc(systemPath+"/restart", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		restarter, ok := service.(restartService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		mutation, ok := service.(MutationService)
		if !ok {
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
			return
		}
		actor, err := authorizeMutation(request, mutation, policy, auth.PermissionRestartService)
		if err != nil {
			writeOperationError(writer, err)
			return
		}
		var body SystemRestartRequest
		if err := decodeJSON(request, &body); err != nil {
			writeOperationError(writer, err)
			return
		}
		if !body.Confirm {
			writeError(writer, http.StatusBadRequest, "confirmation_required", stableMessage("confirmation_required"))
			return
		}
		if err := restarter.RequestRestart(request.Context(), actor, requestID(request), body.Confirm); err != nil {
			writeOperationError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, SystemRestartResponse{Restarting: true})
	})
}

func parseBlockFilter(request *http.Request) (app.BlockFilter, error) {
	filter := app.BlockFilter{Limit: 100}
	if value := request.URL.Query().Get("limit"); value != "" {
		limit, err := strconv.Atoi(value)
		if err != nil || limit < 1 || limit > 500 {
			return app.BlockFilter{}, &requestError{err: errors.New("block limit must be between 1 and 500")}
		}
		filter.Limit = limit
	}
	for _, state := range request.URL.Query()["state"] {
		if state != store.BanStatePending && state != store.BanStateActive && state != store.BanStateExpired && state != store.BanStateRevoked && state != store.BanStateFailed {
			return app.BlockFilter{}, &requestError{err: errors.New("block state is invalid")}
		}
		filter.States = append(filter.States, state)
	}
	return filter, nil
}

func parseUserOperation(path string) (string, string, error) {
	segments := strings.Split(strings.TrimPrefix(path, usersPath+"/"), "/")
	if len(segments) != 2 || segments[0] == "" || (segments[1] != "disable" && segments[1] != "password") || len(segments[0]) > 128 || strings.ContainsAny(segments[0], "\r\n\x00") {
		return "", "", &requestError{err: errors.New("user operation path is invalid")}
	}
	return segments[0], segments[1], nil
}

func authorizeRead(request *http.Request, service browserService, policy PeerPolicy) (mitigation.Actor, error) {
	peer, ok := request.Context().Value(peerContextKey{}).(peer)
	if !ok {
		return mitigation.Actor{}, &apiError{status: http.StatusForbidden, code: "peer_unauthorized"}
	}
	if containsUID(policy.ControlUIDs, peer.UID) {
		return localActor(peer), nil
	}
	principal, err := browserPrincipal(request, service, policy)
	if err != nil {
		return mitigation.Actor{}, err
	}
	if err := auth.Authorize(principal, auth.PermissionRead); err != nil {
		return mitigation.Actor{}, err
	}
	return browserActor(principal), nil
}

func authorizeMutation(request *http.Request, service browserService, policy PeerPolicy, permission auth.Permission) (mitigation.Actor, error) {
	return authorizePermission(request, service, policy, permission, true)
}

func authorizePermission(request *http.Request, service browserService, policy PeerPolicy, permission auth.Permission, requireCSRF bool) (mitigation.Actor, error) {
	peer, ok := request.Context().Value(peerContextKey{}).(peer)
	if !ok {
		return mitigation.Actor{}, &apiError{status: http.StatusForbidden, code: "peer_unauthorized"}
	}
	if containsUID(policy.ControlUIDs, peer.UID) {
		return localActor(peer), nil
	}
	principal, err := browserPrincipal(request, service, policy)
	if err != nil {
		return mitigation.Actor{}, err
	}
	if requireCSRF {
		if err := service.ValidateBrowserCSRF(request.Context(), principal.SessionID, request.Header.Get(CSRFHeader)); err != nil {
			return mitigation.Actor{}, err
		}
	}
	if err := auth.Authorize(principal, permission); err != nil {
		return mitigation.Actor{}, err
	}
	return browserActor(principal), nil
}

func authorizeDirectControlPeer(request *http.Request, policy PeerPolicy) (mitigation.Actor, error) {
	peer, ok := request.Context().Value(peerContextKey{}).(peer)
	if !ok || !containsUID(policy.ControlUIDs, peer.UID) {
		return mitigation.Actor{}, &apiError{status: http.StatusForbidden, code: "peer_unauthorized"}
	}
	return localActor(peer), nil
}

func browserPrincipal(request *http.Request, service browserService, policy PeerPolicy) (auth.Principal, error) {
	if !isWebPeer(request, policy) {
		return auth.Principal{}, &apiError{status: http.StatusForbidden, code: "peer_unauthorized"}
	}
	principal, err := service.BrowserPrincipal(request.Context(), request.Header.Get(SessionHeader))
	if err != nil {
		return auth.Principal{}, err
	}
	return principal, nil
}

func isWebPeer(request *http.Request, policy PeerPolicy) bool {
	peer, ok := request.Context().Value(peerContextKey{}).(peer)
	return ok && containsUID(policy.WebUIDs, peer.UID)
}

func localActor(peer peer) mitigation.Actor {
	uid := peer.UID
	return mitigation.Actor{ID: fmt.Sprintf("local:%d", peer.UID), UID: &uid}
}

func browserActor(principal auth.Principal) mitigation.Actor {
	return mitigation.Actor{ID: "user:" + principal.UserID, UserID: principal.UserID}
}

func containsUID(values []int, uid int) bool {
	for _, value := range values {
		if value == uid {
			return true
		}
	}
	return false
}

func peerForConnection(connection net.Conn) (peer, error) {
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok {
		return peer{}, errors.New("control connection is not a Unix socket")
	}
	raw, err := unixConnection.SyscallConn()
	if err != nil {
		return peer{}, err
	}
	var credentials *unix.Ucred
	var controlErr error
	if err := raw.Control(func(fileDescriptor uintptr) {
		credentials, controlErr = unix.GetsockoptUcred(int(fileDescriptor), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return peer{}, err
	}
	if controlErr != nil || credentials == nil {
		return peer{}, errors.New("read Unix peer credentials")
	}
	return peer{UID: int(credentials.Uid), PID: int(credentials.Pid)}, nil
}

func policySettingsUpdateFromRequest(request *PolicySettingsRequest) *app.PolicySettingsUpdate {
	if request == nil {
		return nil
	}
	update := &app.PolicySettingsUpdate{
		Scope:                     request.Scope,
		WindowSeconds:             request.WindowSeconds,
		ObserveScore:              request.ObserveScore,
		RecommendationScore:       request.RecommendationScore,
		RequireMultipleSignals:    request.RequireMultipleSignals,
		MinimumBanDurationSeconds: request.MinimumBanDurationSeconds,
		DefaultBanDurationSeconds: request.DefaultBanDurationSeconds,
		MaximumBanDurationSeconds: request.MaximumBanDurationSeconds,
		CooldownSeconds:           request.CooldownSeconds,
		MaximumActiveBans:         request.MaximumActiveBans,
	}
	if request.RequestRate != nil {
		update.RequestRate = &app.PolicySignalSettingsView{Threshold: request.RequestRate.Threshold, Weight: request.RequestRate.Weight}
	}
	if request.PathDiversity != nil {
		update.PathDiversity = &app.PolicySignalSettingsView{Threshold: request.PathDiversity.Threshold, Weight: request.PathDiversity.Weight}
	}
	if request.ConnectionBurst != nil {
		update.ConnectionBurst = &app.PolicySignalSettingsView{Threshold: request.ConnectionBurst.Threshold, Weight: request.ConnectionBurst.Weight}
	}
	for _, signal := range request.StatusRatios {
		update.StatusRatios = append(update.StatusRatios, app.PolicyStatusRatioSettingsView{
			Status:    signal.Status,
			Threshold: signal.Threshold,
			Weight:    signal.Weight,
		})
	}
	for _, signal := range request.MethodBursts {
		update.MethodBursts = append(update.MethodBursts, app.PolicyMethodBurstSettingsView{
			Method:    signal.Method,
			Threshold: signal.Threshold,
			Weight:    signal.Weight,
		})
	}
	return update
}

func decodeJSON(request *http.Request, destination any) error {
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return &requestError{err: errors.New("content type must be application/json")}
	}
	decoder := json.NewDecoder(io.LimitReader(request.Body, (16<<10)+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return &requestError{err: errors.New("request JSON is invalid")}
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return &requestError{err: errors.New("request must contain one JSON object")}
	}
	return nil
}

func requestID(request *http.Request) string {
	value := request.Header.Get(RequestIDHeader)
	if parsed, err := uuid.Parse(value); err == nil {
		return parsed.String()
	}
	return uuid.NewString()
}

func writeOperationError(writer http.ResponseWriter, err error) {
	var APIError *apiError
	if errors.As(err, &APIError) {
		writeError(writer, APIError.status, APIError.code, stableMessage(APIError.code))
		return
	}
	var invalidRequest *requestError
	if errors.As(err, &invalidRequest) {
		writeError(writer, http.StatusBadRequest, "invalid_request", stableMessage("invalid_request"))
		return
	}
	var aiRequestError *app.AIRequestError
	if errors.As(err, &aiRequestError) {
		message := aiRequestError.Detail
		if message == "" {
			message = stableMessage("ai_request_failed")
		}
		writeError(writer, http.StatusBadGateway, aiRequestError.Code, message)
		return
	}
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(writer, http.StatusUnauthorized, "invalid_credentials", stableMessage("invalid_credentials"))
	case errors.Is(err, auth.ErrUnauthenticated):
		writeError(writer, http.StatusUnauthorized, "unauthenticated", stableMessage("unauthenticated"))
	case errors.Is(err, auth.ErrForbidden):
		writeError(writer, http.StatusForbidden, "forbidden", stableMessage("forbidden"))
	case errors.Is(err, auth.ErrInvalidCSRF):
		writeError(writer, http.StatusForbidden, "csrf_invalid", stableMessage("csrf_invalid"))
	case errors.Is(err, mitigation.ErrInvalidTarget), errors.Is(err, mitigation.ErrNonHostPrefix), errors.Is(err, mitigation.ErrDurationOutOfBounds), errors.Is(err, mitigation.ErrInvalidReason), errors.Is(err, auth.ErrInvalidUsername), errors.Is(err, auth.ErrInvalidPassword), errors.Is(err, auth.ErrInvalidRole):
		writeError(writer, http.StatusBadRequest, "invalid_request", stableMessage("invalid_request"))
	case errors.Is(err, mitigation.ErrProtectedTarget), errors.Is(err, mitigation.ErrAllowlistedTarget), errors.Is(err, mitigation.ErrNoDirectSource), errors.Is(err, mitigation.ErrPlanNotAuthorized), errors.Is(err, mitigation.ErrBlockCapacity), errors.Is(err, mitigation.ErrDuplicateBlock), errors.Is(err, mitigation.ErrAutomaticIneligible), errors.Is(err, mitigation.ErrAutomaticCooldown), errors.Is(err, auth.ErrBootstrapComplete), errors.Is(err, store.ErrConflict):
		writeError(writer, http.StatusConflict, "conflict", stableMessage("conflict"))
	case errors.Is(err, store.ErrNotFound):
		writeError(writer, http.StatusNotFound, "not_found", stableMessage("not_found"))
	case errors.Is(err, app.ErrUpdateDisabled):
		writeError(writer, http.StatusConflict, "update_disabled", stableMessage("update_disabled"))
	case errors.Is(err, app.ErrSourceBuildDisabled):
		writeError(writer, http.StatusConflict, "source_build_disabled", stableMessage("source_build_disabled"))
	case errors.Is(err, app.ErrUpdateConfirmationRequired):
		writeError(writer, http.StatusBadRequest, "confirmation_required", stableMessage("confirmation_required"))
	case errors.Is(err, app.ErrUpdateNotStaged):
		writeError(writer, http.StatusConflict, "update_not_staged", stableMessage("update_not_staged"))
	case errors.Is(err, app.ErrUpdateNotApplied):
		writeError(writer, http.StatusConflict, "update_not_applied", stableMessage("update_not_applied"))
	case errors.Is(err, app.ErrUpdateInProgress):
		writeError(writer, http.StatusConflict, "update_in_progress", stableMessage("update_in_progress"))
	case errors.Is(err, app.ErrUpdateNotAvailable):
		writeError(writer, http.StatusConflict, "update_not_available", stableMessage("update_not_available"))
	case errors.Is(err, app.ErrInvalidSettings):
		writeError(writer, http.StatusBadRequest, "invalid_request", stableMessage("invalid_request"))
	case errors.Is(err, app.ErrRestartConfirmationRequired):
		writeError(writer, http.StatusBadRequest, "confirmation_required", stableMessage("confirmation_required"))
	case errors.Is(err, app.ErrRestartUnavailable):
		writeError(writer, http.StatusConflict, "restart_unavailable", stableMessage("restart_unavailable"))
	case errors.Is(err, app.ErrFirewallDisabled):
		writeError(writer, http.StatusConflict, "firewall_disabled", stableMessage("firewall_disabled"))
	case errors.Is(err, app.ErrFirewallPlanMismatch):
		writeError(writer, http.StatusConflict, "firewall_plan_mismatch", stableMessage("firewall_plan_mismatch"))
	case errors.Is(err, app.ErrFirewallNotProvisionable):
		writeError(writer, http.StatusConflict, "firewall_not_provisionable", stableMessage("firewall_not_provisionable"))
	case errors.Is(err, app.ErrFirewallProvisionFailed):
		writeError(writer, http.StatusServiceUnavailable, "firewall_provision_failed", stableMessage("firewall_provision_failed"))
	case errors.Is(err, app.ErrFirewallSignatureUnconfirmed):
		writeError(writer, http.StatusConflict, "firewall_signature_unconfirmed", stableMessage("firewall_signature_unconfirmed"))
	case errors.Is(err, app.ErrAIDisabled):
		writeError(writer, http.StatusConflict, "ai_disabled", stableMessage("ai_disabled"))
	case errors.Is(err, app.ErrAIRequestFailed):
		writeError(writer, http.StatusBadGateway, "ai_request_failed", stableMessage("ai_request_failed"))
	default:
		writeError(writer, http.StatusServiceUnavailable, "service_unavailable", stableMessage("service_unavailable"))
	}
}

func stableMessage(code string) string {
	switch code {
	case "invalid_request":
		return "the request is not valid"
	case "invalid_credentials":
		return "the supplied credentials are not accepted"
	case "unauthenticated":
		return "authentication is required"
	case "csrf_invalid":
		return "the request could not be validated"
	case "forbidden", "peer_unauthorized":
		return "the caller is not permitted for this operation"
	case "conflict":
		return "the requested state transition is not allowed"
	case "not_found":
		return "the requested record was not found"
	case "update_disabled":
		return "the update feature is not enabled"
	case "source_build_disabled":
		return "the source build update mode is not enabled"
	case "confirmation_required":
		return "explicit confirmation is required"
	case "update_not_staged":
		return "no verified update bundle is staged"
	case "update_not_applied":
		return "no applied update is available to roll back"
	case "update_in_progress":
		return "an update operation is already in progress"
	case "update_not_available":
		return "no newer release is available"
	case "restart_unavailable":
		return "the daemon cannot restart itself in this process"
	case "ai_disabled":
		return "the AI integration is not enabled"
	case "ai_request_failed":
		return "the configured AI endpoint did not complete the request"
	case "ai_endpoint_unreachable":
		return "the configured AI endpoint could not be reached"
	case "ai_endpoint_timeout":
		return "the configured AI endpoint did not answer within the timeout"
	case "ai_endpoint_unauthorized":
		return "the configured AI endpoint rejected the API key"
	case "ai_endpoint_not_found":
		return "the configured AI endpoint path or model was not found"
	case "ai_endpoint_rejected":
		return "the configured AI endpoint rejected the request"
	case "ai_endpoint_rate_limited":
		return "the configured AI endpoint is rate limiting the request"
	case "ai_endpoint_invalid_response":
		return "the configured AI endpoint did not return a chat completion payload"
	case "ai_invalid_configuration":
		return "the stored AI configuration is not valid"
	case "firewall_disabled":
		return "nftables mutation is disabled"
	case "firewall_plan_mismatch":
		return "the reviewed firewall plan fingerprint does not match the current plan"
	case "firewall_not_provisionable":
		return "the firewall foundation is not absent and safe for provisioning"
	case "firewall_provision_failed":
		return "the firewall foundation could not be created; review the audit record for details"
	case "firewall_signature_unconfirmed":
		return "the firewall foundation did not confirm the required owned structural signature"
	default:
		return "the daemon cannot complete this request"
	}
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	if err := json.NewEncoder(writer).Encode(value); err != nil {
		return
	}
}

func writeError(writer http.ResponseWriter, status int, code, message string) {
	writeJSON(writer, status, ErrorResponse{Code: code, Message: message})
}

func prepareSocketPath(socketPath string) error {
	if !filepath.IsAbs(socketPath) {
		return fmt.Errorf("control socket path must be absolute")
	}
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o750); err != nil {
		return fmt.Errorf("create control socket directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(socketPath), 0o750); err != nil {
		return fmt.Errorf("secure control socket directory: %w", err)
	}
	return removeSocket(socketPath)
}

func removeSocket(socketPath string) error {
	info, err := os.Lstat(socketPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect control socket %q: %w", socketPath, err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refuse to remove non-socket path %q", socketPath)
	}
	if err := os.Remove(socketPath); err != nil {
		return fmt.Errorf("remove control socket %q: %w", socketPath, err)
	}
	return nil
}
