// SPDX-License-Identifier: Apache-2.0

package main

import (
	coreprofile "chimera.dev/configengine/profile"
	"chimera.dev/contracts"
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"chimera.dev/chimeraapp/internal/processresources"
	"chimera.dev/chimeraapp/internal/sessionlifecycle"
	"chimera.dev/chimeraapp/offline/directsetup"
	"chimera.dev/controller/telemetry/sessiondiag"
)

//go:embed web/index.html
var webFS embed.FS

var version = appVersion // release builds may override with -ldflags "-X main.version=..."

type tunnelManager = contracts.ApplicationBackend

type appServer struct {
	lifecycleMu             sync.Mutex
	closing                 bool
	shutdownDone            chan error
	manager                 tunnelManager
	diagnostics             *sessiondiag.Collector
	processResources        *processresources.Observer // ordinary local host only
	refreshDiagnostics      func(context.Context) error
	lastDiagnosticSuccess   time.Time // lifecycleMu; zero after an unavailable observation
	diagnosticExportMu      sync.Mutex
	nextDiagnosticExport    time.Time
	diagnosticExportBusy    bool
	endurance               *enduranceRecorder
	backendDone             func() <-chan struct{} // existing adapter lifecycle signal
	directWatchStop         chan struct{}          // current ordinary session, under lifecycleMu
	directCleanupFailed     bool                   // unresolved cleanup blocks replacement
	logs                    *LogStore
	token                   string
	origin                  string
	serverStoreMu           sync.Mutex // serialises local server collection operations
	serverStorePathOverride string     // tests only; empty uses the user config directory
	defaultIface            string
	windowsOrdinaryDesktop  bool
	server                  *http.Server
	// blockLeftBehind and restoreHost read and remove a kill switch left by an
	// earlier session; blockedByEarlier is the last reading (lifecycleMu).
	blockLeftBehind  func() (bool, error)
	restoreHost      func() error
	blockedByEarlier bool
	settingsMu       sync.Mutex
	setHiding        func(string) error
	// Backup servers. blockHeld (lifecycleMu): the kill switch of a session
	// that has ended is still up, on purpose. backupMu guards the watcher.
	keepBlocked    func(bool)
	joinServers    func(first, second string) string // two servers in a row
	secondName     string                            // under lifecycleMu: of the session
	networkPresent func() bool
	blockHeld      bool
	backupMu       sync.Mutex
	backupCancel   context.CancelFunc
	backupState    *backupView
	setupJob       serverSetupJob
	auto           autoConnecting
	blocking       *adBlocking
	blockAds       atomic.Bool
	speedTest      speedTest
	autostartState func() bool // tests replace these two
	autostartSet   func(bool) error
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version" || os.Args[1] == "-version") {
		if len(os.Args) != 2 {
			log.Fatal("usage: chimera version")
		}
		fmt.Println("Chimera", version)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "ordinary-identity" {
		if err := runOrdinaryIdentityCommand(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "ordinary-audit" {
		if err := runOrdinaryAuditCommand(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "ordinary-profile" {
		if err := runOrdinaryProfileCommand(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "inspect-build" {
		if err := runModuleInventory(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "recover" {
		if err := runRecover(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "setup-server" {
		if err := runServerSetup(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "verify-release" {
		if err := runReleaseCheck(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	keygen := flag.Bool("keygen", false, "generate a WireGuard-compatible key pair")
	iface := flag.String("interface", "", "default tunnel interface name")
	noBrowser := flag.Bool("no-browser", false, "print the local URL instead of opening a browser")
	background := flag.Bool("background", false, "start without opening the page (used when Chimera starts with the computer)")
	elevated := flag.Bool("elevated", false, "internal elevation marker")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected positional arguments; use -h for available options")
	}
	if err := validateStandaloneKeygen(flag.CommandLine); err != nil {
		log.Fatal(err)
	}
	if *keygen {
		pair, err := coreprofile.GenerateKeyPair()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("PrivateKey = %s\nPublicKey = %s\n", pair.PrivateKey, pair.PublicKey)
		return
	}
	if (runtime.GOOS == "windows" || runtime.GOOS == "darwin" && !*noBrowser && !*background) && !isElevated() {
		if *elevated {
			log.Fatal("elevation was requested but the process is not elevated")
		}
		if err := relaunchElevated(); err != nil {
			log.Fatalf("administrator elevation required: %v", err)
		}
		return
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		log.Fatal("run Chimera as root for TUN and route configuration: sudo ./chimera")
	}
	prepareHost()
	if address := (&appServer{}).findRunning(); address != "" && !*noBrowser {
		if *background {
			return
		}
		fmt.Println("Chimera is already running. Open this private local URL in your browser: " + address)
		if opensPage {
			_ = openBrowser(address)
		}
		return
	}
	if *background {
		leaveConsole()
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	err := runApp(sig, hostOptions{iface: *iface}, func(launchURL string, logs *LogStore) {
		if *background {
			return
		}
		if !*noBrowser && opensPage {
			go func() {
				if err := openBrowser(launchURL); err != nil {
					logs.Add("WARN", "could not open browser automatically; use the local launcher")
				}
			}()
		} else {
			fmt.Println("Open this private local URL in your browser: " + launchURL)
		}
	})
	signal.Stop(sig)
	if err != nil {
		log.Fatal(err)
	}
}

// hostOptions is what differs between the systems Chimera runs on.
type hostOptions struct {
	iface   string
	started func(*appServer) // may be nil
}

// runApp serves the page and owns the VPN until the user quits. ready gets the
// private address of the page.
func runApp(sig <-chan os.Signal, host hostOptions, ready func(string, *LogStore)) error {
	logs, diagnostics, err := composeDesktopTelemetry()
	if err != nil {
		return errors.New("diagnostics initialization failed")
	}
	// Reserve the local control prerequisites before constructing the
	// adapter owner. Failure here cannot leave an admitted native session.
	local, err := sessionlifecycle.ReserveLocal()
	if err != nil {
		return err
	}
	listener := local.Listener
	defer listener.Close()
	logf := func(level, message string) { logs.Add(level, message) }
	logs.Add("INFO", "Chimera Core desktop controller starting; VPN profile remains in memory only")
	mux := http.NewServeMux()
	app := &appServer{logs: logs, token: local.Token, origin: local.Origin, defaultIface: host.iface, shutdownDone: make(chan error, 1), diagnostics: diagnostics}
	if err := configureDesktopBackend(app, logf); err != nil {
		_ = listener.Close()
		return err
	}
	app.processResources, err = processresources.NewObserver()
	if err != nil {
		logs.Add("WARN", "Local process resource diagnostics unavailable")
	}
	mux.HandleFunc("/api/diagnostics", app.authorized(app.diagnosticStatus))
	mux.HandleFunc("/api/diagnostics/export", app.authorized(app.diagnosticExport))
	app.endurance = newEnduranceRecorder(app.manager.Status, "")
	mux.HandleFunc("/api/endurance", app.authorized(app.enduranceStatus))
	mux.HandleFunc("/api/endurance/export", app.authorized(app.enduranceExport))
	mux.HandleFunc("/", app.index)
	mux.HandleFunc("/api/status", app.authorized(app.status))
	mux.HandleFunc("/api/logs", app.authorized(app.logOutput))
	mux.HandleFunc("/api/connect", app.authorized(app.connect))
	mux.HandleFunc("/api/server-setup", app.authorized(app.serverSetup))
	mux.HandleFunc("/api/settings", app.authorized(app.settings))
	mux.HandleFunc("/api/servers", app.authorized(app.servers))
	mux.HandleFunc("/api/disconnect", app.authorized(app.disconnect))
	mux.HandleFunc("/api/restore", app.authorized(app.restore))
	mux.HandleFunc("/api/keygen", app.authorized(app.keygen))
	mux.HandleFunc("/api/quit", app.authorized(app.quit))
	mux.HandleFunc("/api/speed", app.authorized(app.speed))
	mux.HandleFunc("/api/servers/distance", app.authorized(app.distances))
	mux.HandleFunc("/api/qr", app.authorized(app.qrCodes))
	app.blocking = newAdBlocking()
	app.applySettings(app.loadSettings())
	if host.started != nil {
		host.started(app)
	}
	server := &http.Server{
		Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		// Connecting on Windows runs several native commands in turn; the
		// answer must still arrive on a slow machine.
		WriteTimeout: 3 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20,
	}
	app.server = server
	starting, stopStarting := context.WithCancel(context.Background())
	defer stopStarting()
	retire := func() {}
	serveErr := app.serveDesktopHost(listener, sig, func() {
		launchURL := app.origin + "#" + app.token
		retire = app.announceRunning(launchURL)
		go app.connectAtStart(starting)
		go app.keepBlocking(starting)
		logs.Add("INFO", "Loopback-only control UI listening at "+app.origin)
		ready(launchURL, logs)
	}, func(err error) {
		log.Printf("shutdown cleanup failed; replacement refused; retry shutdown: %v", err)
	})
	stopStarting()
	retire()
	if serveErr != nil {
		return fmt.Errorf("application shutdown: %w", serveErr)
	}
	return nil
}

func (a *appServer) index(w http.ResponseWriter, r *http.Request) {
	privatePageResponse(w)
	if r.Host != strings.TrimPrefix(a.origin, "http://") {
		http.Error(w, "invalid host", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet || r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	tpl, err := template.ParseFS(webFS, "web/index.html")
	if err != nil {
		http.Error(w, "UI unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	observationOptions, runtimeOptions := directsetup.ObservationOptions, directsetup.RuntimeOptions
	if a.windowsOrdinaryDesktop {
		observationOptions, runtimeOptions = windowsOrdinaryOptions, windowsOrdinaryOptions
	}
	_ = tpl.Execute(w, map[string]any{"WindowsOrdinary": a.windowsOrdinaryDesktop, "Version": version, "DirectClientAddress": directsetup.ClientAddress, "DirectServerPeer": directsetup.ServerPeer, "DirectPort": directsetup.Port, "DirectMTU": directsetup.MTU, "DirectRuntimeOptions": runtimeOptions, "DirectObservationOptions": observationOptions})
}

func (a *appServer) authorized(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		privateResponse(w)
		if r.Host != strings.TrimPrefix(a.origin, "http://") {
			http.Error(w, "invalid host", http.StatusForbidden)
			return
		}
		auth := r.Header.Values("Authorization")
		if len(auth) != 1 || subtle.ConstantTimeCompare([]byte(auth[0]), []byte("Bearer "+a.token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			origins := r.Header.Values("Origin")
			if len(origins) != 1 || origins[0] != a.origin {
				http.Error(w, "invalid origin", http.StatusForbidden)
				return
			}
		}
		next(w, r)
	}
}

func (a *appServer) status(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Status polling is observational. Do not queue it behind connection
	// admission, cleanup, or another status read.
	if !a.lifecycleMu.TryLock() {
		if a.writeMovingStatus(w) {
			return
		}
		w.Header().Set("Retry-After", "1")
		http.Error(w, "application lifecycle busy", http.StatusServiceUnavailable)
		return
	}
	s := a.statusLocked()
	a.lifecycleMu.Unlock()
	writeJSON(w, s)
}

// All HTTP lifecycle responses use the same host-side cleanup state.
func (a *appServer) statusLocked() applicationStatus {
	s := a.manager.Status()
	if a.directCleanupFailed {
		s.Connected = false
		s.ConnectionState = "cleanup_failed"
		s.LastError = "Tunnel cleanup unconfirmed; fresh supervised process required"
	}
	out := describeApplicationStatus(s, a.closing, a.diagnostics != nil && a.refreshDiagnostics != nil)
	out.BlockedByEarlierSession = a.blockedByEarlier && !s.Active
	if out.SecondServer != "" {
		out.SecondServerName = a.secondName
	}
	out.Backup = a.backupNow()
	out.Blocking = a.blocking.now()
	if a.blockHeld && !s.Active && !a.closing && s.ConnectionState == "disconnected" {
		// Between two tries: still on, and OFF has something to end.
		out.Active, out.ConnectionState = true, "switching_server"
	}
	// Publish canonical health alongside the same lifecycle-serialised status.
	// No extra backend polling or security decisions occur on a status read.
	out.attachDiagnostic(a.currentDiagnosticLocked(out, time.Now()))
	if !a.closing && a.processResources != nil {
		out.ProcessResources = a.processResources.Snapshot()
	}
	return out
}
func (a *appServer) logOutput(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	lines := a.logs.Snapshot()
	if lines == nil {
		lines = []string{}
	}
	writeJSON(w, map[string][]string{"lines": lines})
}
func (a *appServer) connect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxConnectionRequestBytes)
	defer r.Body.Close()
	req, err := readConnectionRequest(r.Body)
	if err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.Config) == "" {
		http.Error(w, "configuration is empty", http.StatusBadRequest)
		return
	}
	// Protection requests are honoured by the profile itself: full tunnel,
	// kill switch and VPN DNS come from AllowedIPs = 0.0.0.0/0 (+ DNS), and
	// continuous PQ from ChimeraPQ = true. A request the profile cannot
	// satisfy is refused before any network change.
	if msg := unmetProtectionRequest(req); msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	if req.Interface == "" {
		req.Interface = a.defaultIface
	}
	result := a.startConnection(r.Context(), req)
	result.write(w)
}

// Keep the lifecycle lock around resource operations and the status snapshot,
// never around writes to an HTTP client. A slow reader cannot own a tunnel.
type lifecycleResponse struct {
	status  applicationStatus
	code    int
	message string
}

func lifecycleError(code int, message string) lifecycleResponse {
	return lifecycleResponse{code: code, message: localDisplayMessage(message)}
}

func (r lifecycleResponse) write(w http.ResponseWriter) {
	if r.code != 0 {
		http.Error(w, r.message, r.code)
		return
	}
	writeJSON(w, r.status)
}

func (a *appServer) startConnection(ctx context.Context, req connectionRequest) lifecycleResponse {
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if a.blockHeld {
		return lifecycleError(http.StatusConflict, "Chimera is moving to another server; press OFF first")
	}
	result := a.connectLocked(ctx, req)
	if result.code == 0 {
		a.watchServer(req)
	}
	return result
}

func (a *appServer) connectLocked(ctx context.Context, req connectionRequest) lifecycleResponse {
	config, iface, record := req.Config, req.Interface, req.RecordEndurance
	// A queued connect that was abandoned before admission must not start a
	// new session. Once admitted, the host remains responsible for cleanup.
	if ctx.Err() != nil {
		return lifecycleError(http.StatusRequestTimeout, "connection request cancelled before admission")
	}
	if a.closing {
		return lifecycleError(http.StatusConflict, "shutdown in progress")
	}
	if a.endurance != nil && a.endurance.snapshot().Running {
		return lifecycleError(http.StatusConflict, "An endurance recording is still running; disconnect first to preserve the report")
	}
	if record && a.endurance == nil {
		return lifecycleError(http.StatusServiceUnavailable, "endurance recording unavailable")
	}
	config, inside, second, err := a.withSecondServer(config)
	if err == nil {
		err = a.connectManagedContext(ctx, config, iface)
	}
	if err != nil {
		if a.logs != nil {
			a.logs.Add("ERROR", err.Error())
		}
		return lifecycleError(http.StatusBadRequest, err.Error())
	}
	a.secondName = second
	if second != "" && a.endurance != nil {
		a.endurance.setTarget(enduranceTargetFor(inside))
	}
	if record {
		if err := a.endurance.start(enduranceProbes(inside)); err != nil {
			if a.logs != nil {
				a.logs.Add("ERROR", "Endurance recording could not start; disconnecting")
			}
			if cleanup := a.disconnectManaged(); cleanup != nil {
				return lifecycleError(http.StatusInternalServerError, "recording failed; tunnel cleanup failed")
			}
			return lifecycleError(http.StatusInternalServerError, "Could not create endurance report; tunnel disconnected")
		}
	}
	status := a.statusLocked()
	// The final readback can block while the request is cancelled. Do not
	// publish an abandoned connection or leave the admitted owner behind.
	if ctx.Err() != nil {
		if a.endurance != nil {
			a.endurance.stop()
		}
		if err := a.disconnectManaged(); err != nil {
			return lifecycleError(http.StatusInternalServerError, "connection cancelled; tunnel cleanup failed")
		}
		return lifecycleError(http.StatusRequestTimeout, "connection request cancelled before completion")
	}
	// Ordinary external workers must still own the admitted interface when
	// the final HTTP acknowledgement is prepared. A successful earlier
	// startup receipt is not proof of current readiness.
	if err := a.confirmRequestedProtection(req, status); err != nil {
		if a.endurance != nil {
			a.endurance.stop()
		}
		if cleanup := a.disconnectManaged(); cleanup != nil {
			return lifecycleError(http.StatusInternalServerError, errors.Join(err, errors.New("tunnel cleanup failed")).Error())
		}
		return lifecycleError(http.StatusConflict, err.Error())
	}
	return lifecycleResponse{status: status}
}

func (a *appServer) disconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// An admitted disconnect is not cancelled by an abandoned HTTP response.
	a.stopConnection().write(w)
}

func (a *appServer) stopConnection() lifecycleResponse {
	a.auto.stop()
	a.stopWatchingServer() // before waiting for a move to end
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if a.closing {
		return lifecycleError(http.StatusConflict, "shutdown in progress")
	}
	if a.endurance != nil {
		a.endurance.stop()
	}
	a.stopWatchingServer() // or one that began while waiting
	if err := a.disconnectManaged(); err != nil {
		return lifecycleError(http.StatusInternalServerError, err.Error())
	}
	if err := a.releaseHeldBlock(); err != nil {
		return lifecycleError(http.StatusInternalServerError, "the internet is still blocked: "+err.Error())
	}
	return lifecycleResponse{status: a.statusLocked()}
}
func (a *appServer) keygen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	pair, err := coreprofile.GenerateKeyPair()
	if err != nil {
		http.Error(w, "key generation failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, pair)
}
func (a *appServer) quit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	started, err := a.beginShutdown()
	if err != nil {
		http.Error(w, localDisplayMessage(err.Error()), http.StatusInternalServerError)
		return
	}
	if !started {
		http.Error(w, "shutdown in progress", http.StatusConflict)
		return
	}
	// Cleanup has completed. Shutdown must proceed even if the caller stops
	// reading its acknowledgement. Shutdown waits for handlers only boundedly.
	go a.shutdown()
	writeJSON(w, map[string]string{"status": "shutting_down"})
}

// Serialize shutdown with connect. Never advertise successful teardown if
// the manager reports an unresolved cleanup failure.
func (a *appServer) beginShutdown() (bool, error) {
	a.stopWatchingServer()
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if a.closing {
		return false, nil
	}
	if a.endurance != nil {
		a.endurance.stop()
	}
	if err := a.disconnectManaged(); err != nil {
		return false, err
	}
	if err := a.releaseHeldBlock(); err != nil {
		return false, err
	}
	a.stopWatchingServer()
	a.closing = true
	return true, nil
}
func (a *appServer) shutdown() { a.shutdownWithError(nil) }

func (a *appServer) shutdownWithError(cause error) {
	err := sessionlifecycle.ShutdownHTTP(a.server, 5*time.Second)
	a.shutdownDone <- errors.Join(cause, err)
}
func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(value)
}

// Apply the same non-cacheable response policy to success and error paths.
func privateResponse(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

// All private local pages share the same response policy, even on errors.
func privatePageResponse(w http.ResponseWriter) {
	privateResponse(w)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
}
