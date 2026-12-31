// Package upload sends the inventory to trackmydeps and returns its findings.
package upload

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Payload is everything the agent sends. Nothing else leaves the machine: no file contents, no manifests,
// no environment, no host details beyond Host (server mode only). The README documents this schema.
type Payload struct {
	Project Project `json:"project"`
	// Host: only in server mode (cve-monitor server); a scan never sends it.
	Host      *Host      `json:"host,omitempty"`
	Lockfiles []Lockfile `json:"lockfiles"`
}

// Host is the running kernel of a server, null when unknown (an exported image has none).
type Host struct {
	Kernel *string `json:"kernel"`
}

type Project struct {
	Name   string  `json:"name"`
	Branch *string `json:"branch"`
	Commit *string `json:"commit"`
}

type Lockfile struct {
	Path      string `json:"path"`
	Ecosystem string `json:"ecosystem"`
	// Toolchains: prebuilt libraries (ecosystem Native), the compilers their objects name ("GCC 16.2.0"): metadata.
	Toolchains []string  `json:"toolchains,omitempty"`
	Packages   []Package `json:"packages"`
}

type Package struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	IsDev    *bool  `json:"isDev"`
	IsDirect *bool  `json:"isDirect"`
	// Informational: Go's stdlib from the go directive (a minimum version); sent only when true.
	Informational bool `json:"informational,omitempty"`
	// Binaries: the installed binary packages of an OS source package (server mode only).
	Binaries []string `json:"binaries,omitempty"`
	// Path: git submodules, where the submodule is checked out relative to its .gitmodules (the dashboard's upgrade
	// command runs git -C there); CMake dependencies, the file declaring it relative to the CMakeLists.txt; Meson
	// subprojects, the wrap relative to the meson.build.
	Path string `json:"path,omitempty"`
	// Declaration: CMake dependencies, what pins it (GIT_TAG, URL or CPM): the dashboard's upgrade hint.
	Declaration string `json:"declaration,omitempty"`
	// UncheckedReason: CMake dependencies that can't be read without building (cmake-variable, cmake-archive-url,
	// cmake-not-git, cmake-relative-url) and Meson wraps that aren't a pinned [wrap-git] (wrap-*): the server lists
	// them as not checked, never clean. Prebuilt libraries: binary-no-version and binary-version-conflict (not
	// clean), binary-unknown (a file no library of the table matches, listed apart, never "not clean"). Conan and vcpkg
	// packages: conan-* (a range, a computed requirement) and vcpkg-* (no baseline, another registry). Server mode:
	// dpkg-no-version (a dpkg package on disk without a version). go.mod below go 1.17: go-mod-incomplete on the
	// "transitive modules" entry standing for the modules it leaves out.
	UncheckedReason string `json:"uncheckedReason,omitempty"`
	// Baseline: vcpkg dependencies without an override, the microsoft/vcpkg commit whose versions/baseline.json the
	// server reads their version from (Version is empty, or ">=X" for a minimum).
	Baseline string `json:"baseline,omitempty"`
	// Evidence: prebuilt libraries, how sure the version is (strong, medium, weak; weak never alerts).
	Evidence string `json:"evidence,omitempty"`
	// EvidenceSources: prebuilt libraries, where the version was read (`lzo_version() = 0x1080`), at most 4.
	EvidenceSources []string `json:"evidenceSources,omitempty"`
}

// Result is the server's answer.
type Result struct {
	Project struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
		URL  string `json:"url"`
	} `json:"project"`
	Stored   bool           `json:"stored"`
	Summary  map[string]int `json:"summary"`
	Findings []Finding      `json:"findings"`
	// Unchecked: packages the server couldn't check for advisories (no exact version, or a branch like dev-main).
	// Counted in the output, never for --fail-on; an older server omits it.
	Unchecked []Unchecked `json:"unchecked"`
	// Floating: GIT packages pinned to a branch or HEAD (CMake, Meson): the code they build moves without a project change.
	// Printed, never for --fail-on; an older server omits it.
	Floating []Floating `json:"floating"`
	// Private: GIT packages of private repositories that look like no library: no advisory database covers them.
	// Printed, never for --fail-on; an older server omits it.
	Private []Private `json:"private"`
	// Unrecognized: binaries no library of the table matches (in-house or not supported yet). Printed, never "not
	// clean" and never for --fail-on; an older server omits it.
	Unrecognized []Unrecognized `json:"unrecognized"`
}

type Unrecognized struct {
	LockfilePath string `json:"lockfilePath"`
	Package      string `json:"package"`
}

type Private struct {
	LockfilePath string `json:"lockfilePath"`
	Package      string `json:"package"`
	Version      string `json:"version"`
}

type Floating struct {
	LockfilePath string `json:"lockfilePath"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	Ref          string `json:"ref"` // "branch" or "HEAD"
}

type Unchecked struct {
	LockfilePath string `json:"lockfilePath"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	// Reason: GIT packages the server couldn't check: a lookup that failed (commit-query-failed, fork-lookup-failed,
	// ref-lookup-failed), a ref it couldn't resolve, or a CMake declaration or Meson wrap this CLI couldn't read (cmake-*, wrap-*); empty for
	// packages without an exact version.
	Reason string `json:"reason,omitempty"`
	// Like: reason unmatched-fork, the library (repository URL) the private repository looks like.
	Like string `json:"like,omitempty"`
	// Error: reason file-rejected (a lockfile whose inventory the scanner refused, e.g. too large), the scanner's reason.
	Error string `json:"error,omitempty"`
}

type Finding struct {
	LockfilePath     string   `json:"lockfilePath"`
	AdvisoryID       string   `json:"advisoryId"`
	Aliases          []string `json:"aliases"`
	Package          string   `json:"package"`
	InstalledVersion string   `json:"installedVersion"`
	FixedVersion     *string  `json:"fixedVersion"`
	UpgradeTarget    *string  `json:"upgradeTarget"`
	Priority         string   `json:"priority"`
	IsDev            *bool    `json:"isDev"`
	IsDirect         *bool    `json:"isDirect"`
	Ignored          bool     `json:"ignored"`
	// Informational: listed for reference, never alerted (Go stdlib from the go directive, OS packages without a fix).
	Informational bool `json:"informational"`
	// InstalledTag: git submodules, the release tag the pinned commit is (an older server omits it).
	InstalledTag *string `json:"installedTag,omitempty"`
	// ReleaseUnchecked: git submodules, GitHub's release list failed: no UpgradeTarget without a stored list, else
	// one resting on a list older than a week.
	ReleaseUnchecked bool `json:"releaseUnchecked,omitempty"`
	// FixedVersions: git submodules pinned between tags whose advisory was fixed on several branches: each branch's
	// fix (a release tag or a commit), since the submodule's branch is unknown; FixedVersion is null then.
	FixedVersions []string `json:"fixedVersions,omitempty"`
	// FixBranch: git submodules between tags, "unknown" when no fix is known to be on the submodule's branch, "other"
	// when none is; empty when the fixes are its branch's.
	FixBranch string `json:"fixBranch,omitempty"`
	// Disputed: git submodules, OSV's commit graph names the commit but the advisory's version ranges leave the release
	// out; informational, never counted (an older server omits it).
	Disputed bool `json:"disputed,omitempty"`
	// Floating: pinned to a branch or HEAD (CMake, Meson), the scanned commit moves without a project change.
	Floating bool `json:"floating,omitempty"`
	// MirrorOf: GIT, the upstream whose advisories matched (a fork's, or a private mirror's); MirrorEvidence says how:
	// "fork" (the platform's fork API) or "commit" (the pinned commit is the upstream's). An older server omits both.
	MirrorOf       string `json:"mirrorOf,omitempty"`
	MirrorEvidence string `json:"mirrorEvidence,omitempty"`
	// Estimated: prebuilt libraries, the version was read from the binary with this evidence (strong, medium, weak).
	Estimated string `json:"estimated,omitempty"`
}

// Kind tells the CLI which exit code an error gets.
type Kind int

const (
	Network  Kind = iota // network error or server failure, after retries
	Auth                 // 401/403
	Rejected             // 422: the server refused the inventory (e.g. the agent project limit)
	Busy                 // 409 with Retry-After: a scan of the project is running; retried up to BusyLimit
	Limited              // 429 with Retry-After: waited for while --timeout allows, then an error like Network
	NoResult             // a redirect or an answer without a scan result: never retried, never a clean scan
)

// Error never contains the token.
type Error struct {
	Kind Kind
	Msg  string
	// RetryAfter is the server's Retry-After for a Busy or Limited error.
	RetryAfter time.Duration
	// Status is the HTTP status the server answered with (0 for a network error).
	Status int
}

func (e *Error) Error() string { return e.Msg }

// Client posts inventories. Sleep is replaceable so tests don't wait for the backoff.
type Client struct {
	URL       string
	Token     string
	UserAgent string
	HTTP      *http.Client
	Sleep     func(time.Duration)
	// Wait is how long Send waits for a queued upload's scan; DefaultWait when zero.
	Wait time.Duration
	// Notify, when set, tells the user about a long wait.
	Notify func(string)
	waited time.Duration // of Wait, by this Send: rate limits and polls together
}

// DefaultWait is how long a queued upload is waited for (--timeout).
const DefaultWait = 10 * time.Minute

// pollEvery is the wait between two looks at a queued upload when the server names none.
const pollEvery = 2 * time.Second

// Backoff between attempts: 3 retries after the first try.
var Backoff = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}

// BusyLimit is how long an upload keeps retrying while a scan of its project runs (409 + Retry-After): at least what
// the server asks, doubling up to two minutes between tries.
var BusyLimit = 10 * time.Minute

// NewHTTPClient: 10 s to connect, 60 s per request.
func NewHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	transport.TLSHandshakeTimeout = 10 * time.Second
	return &http.Client{Timeout: 60 * time.Second, Transport: transport}
}

// Send uploads the payload and returns the server's findings. It posts to /api/agent/uploads, which queues the scan
// (202) and is polled until it is done, so a long scan never runs into a request timeout. raw is the answer as received.
func (c *Client) Send(ctx context.Context, payload Payload) (result Result, raw []byte, err error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return result, nil, err
	}
	c.waited = 0
	base := strings.TrimRight(c.URL, "/")
	raw, accepted, err := c.send(ctx, base+"/api/agent/uploads", body, payload)
	if err == nil && accepted != nil {
		raw, err = c.wait(ctx, base, accepted, payload)
	}
	if err != nil {
		return result, nil, err
	}
	// Every answer names the project and has both lists, empty or not: any other JSON is no scan, never a clean one.
	if err := json.Unmarshal(raw, &result); err != nil || result.Project.ID == 0 && result.Project.Name == "" || result.Summary == nil || result.Findings == nil {
		return Result{}, nil, notOurs()
	}
	return result, raw, nil
}

func notOurs() *Error {
	return &Error{Kind: NoResult, Msg: "The server answered with something other than a scan result; check CVE_MONITOR_URL."}
}

func (c *Client) limit() time.Duration {
	if c.Wait <= 0 {
		return DefaultWait
	}
	return c.Wait
}

// again waits before another try after err, false when there is none: a rate limit as long as the server says while
// Wait allows, a network or server error by Backoff. err is the one to report.
func (c *Client) again(err error, attempt *int) (bool, error) {
	var e *Error
	if !errors.As(err, &e) {
		return false, err
	}
	switch {
	case e.Kind == Limited && c.waited+e.RetryAfter > c.limit():
		return false, &Error{Kind: Network, Status: e.Status, Msg: fmt.Sprintf("%s The server asks to wait %s, which doesn't fit in --timeout (%s). There is no result: run it again later.", e.Msg, e.RetryAfter, c.limit())}
	case e.Kind == Limited:
		if c.Notify != nil {
			c.Notify(fmt.Sprintf("%s Trying again in %s, as the server asks.", e.Msg, e.RetryAfter))
		}
		c.Sleep(e.RetryAfter)
		c.waited += e.RetryAfter
		return true, nil
	case e.Kind == Network && *attempt < len(Backoff):
		c.Sleep(Backoff[*attempt])
		*attempt++
		return true, nil
	}
	return false, err
}

// queued is a 202's answer: the upload's id, where to look at it and when.
type queued struct {
	ID         string `json:"id"`
	location   string
	retryAfter time.Duration
}

// wait polls a queued upload until it is done (its result) or failed (the error its status would have been), within
// Wait.
func (c *Client) wait(ctx context.Context, base string, q *queued, payload Payload) ([]byte, error) {
	limit := c.limit()
	next := q.retryAfter
	for {
		if c.waited+next > limit {
			return nil, &Error{Kind: Network, Msg: fmt.Sprintf("The scan didn't finish within %s; it goes on on the server, its findings show in the dashboard. Wait longer with --timeout.", limit)}
		}
		c.Sleep(next)
		c.waited += next
		raw, headers, err := c.get(ctx, base+q.location)
		if err != nil {
			return nil, err
		}
		var state struct {
			Status     string          `json:"status"`
			Result     json.RawMessage `json:"result"`
			HTTPStatus int             `json:"httpStatus"`
			Error      string          `json:"error"`
		}
		if json.Unmarshal(raw, &state) != nil {
			return nil, notOurs()
		}
		switch state.Status {
		case "done":
			return state.Result, nil
		case "failed":
			// The status says why, read like a request's own.
			failed, _ := json.Marshal(map[string]string{"error": state.Error})
			return nil, statusError(state.HTTPStatus, failed, http.Header{}, payload)
		}
		next = retryAfter(headers, pollEvery)
	}
}

// get reads a queued upload's state, trying again like a post.
func (c *Client) get(ctx context.Context, endpoint string) ([]byte, http.Header, error) {
	for attempt := 0; ; {
		raw, status, headers, err := c.do(ctx, http.MethodGet, endpoint, nil)
		if err == nil && status != http.StatusOK {
			err = statusError(status, raw, headers, Payload{})
		}
		if err == nil {
			return raw, headers, nil
		}
		if retry, err := c.again(err, &attempt); !retry {
			return nil, nil, err
		}
	}
}

// send posts the payload to endpoint, trying again after network errors, rate limits and 5xx, and waiting while its
// project is busy.
// It returns the answer of a 200, or the queued upload of a 202.
func (c *Client) send(ctx context.Context, endpoint string, body []byte, payload Payload) (raw []byte, accepted *queued, err error) {
	var busyWaited, busyNext time.Duration
	for attempt := 0; ; {
		raw, accepted, err = c.post(ctx, endpoint, body, payload)
		var uploadErr *Error
		if err != nil && errors.As(err, &uploadErr) && uploadErr.Kind == Busy {
			busyNext = min(max(uploadErr.RetryAfter, 2*busyNext), 2*time.Minute)
			if busyWaited+busyNext > BusyLimit {
				return nil, nil, &Error{Kind: Network, Msg: uploadErr.Msg}
			}
			c.Sleep(busyNext)
			busyWaited += busyNext
			continue
		}
		if err == nil {
			return raw, accepted, nil
		}
		if retry, err := c.again(err, &attempt); !retry {
			return nil, nil, err
		}
	}
}

func (c *Client) post(ctx context.Context, endpoint string, body []byte, payload Payload) ([]byte, *queued, error) {
	raw, status, headers, err := c.do(ctx, http.MethodPost, endpoint, body)
	switch {
	case err != nil:
		return nil, nil, err
	case status == http.StatusOK:
		return raw, nil, nil
	case status == http.StatusAccepted:
		q := &queued{location: headers.Get("Location"), retryAfter: retryAfter(headers, pollEvery)}
		// Only a path on this server: the token goes nowhere else.
		if json.Unmarshal(raw, q) != nil || q.ID == "" || q.location != "/api/agent/uploads/"+q.ID {
			return nil, nil, notOurs()
		}
		return nil, q, nil
	}
	if status == http.StatusNotFound {
		return nil, nil, &Error{Kind: Rejected, Status: status, Msg: "There is no TrackMyDeps upload API at this address (404), so nothing was checked. CVE_MONITOR_URL is the dashboard's address without a path, https://trackmydeps.com; a server of your own may be older than this CLI needs."}
	}
	return nil, nil, statusError(status, raw, headers, payload)
}

// do sends one request with the token and returns the answer as received.
func (c *Client) do(ctx context.Context, method, endpoint string, body []byte) ([]byte, int, http.Header, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, 0, nil, &Error{Kind: Rejected, Msg: "CVE_MONITOR_URL is not a valid URL."}
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	// Never followed, whatever client this is: a redirect would take the token or the inventory to another address (Go
	// keeps the Authorization header on the same host, also from https to http).
	client := *c.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		// The URL error names the endpoint, never headers, so the token can't appear in it.
		return nil, 0, nil, &Error{Kind: Network, Msg: "Could not reach trackmydeps: " + err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, 0, nil, &Error{Kind: Network, Msg: "Reading the answer failed: " + err.Error()}
	}
	return raw, resp.StatusCode, resp.Header, nil
}

// retryAfter is a Retry-After (seconds or a date), or fallback. At most a year: a larger number overflows a Duration.
func retryAfter(headers http.Header, fallback time.Duration) time.Duration {
	const most = 365 * 24 * time.Hour
	value := strings.TrimSpace(headers.Get("Retry-After"))
	if seconds, err := strconv.ParseUint(value, 10, 64); seconds > 0 && (err == nil || errors.Is(err, strconv.ErrRange)) {
		return time.Duration(min(seconds, uint64(most/time.Second))) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		return min(max(time.Until(at).Round(time.Second), time.Second), most)
	}
	return fallback
}

// statusError is the Error for an answer other than 200 or 202 (or a queued upload that failed with that status).
func statusError(status int, raw []byte, headers http.Header, payload Payload) error {
	err := statusKind(status, raw, headers, payload)
	err.Status = status
	return err
}

func statusKind(status int, raw []byte, headers http.Header, payload Payload) *Error {
	switch {
	case status >= 300 && status < 400:
		// Only where to: the rest of a Location may hold a token.
		target := "another address"
		if to, err := url.Parse(headers.Get("Location")); err == nil && to.Host != "" {
			target = to.Scheme + "://" + to.Host
		}
		return &Error{Kind: NoResult, Msg: fmt.Sprintf("The server answered with a redirect (%d) to %s, which is never followed: the token goes only to CVE_MONITOR_URL. Set it to the final address.", status, target)}
	case status == http.StatusTooManyRequests && retryAfter(headers, 0) > 0:
		return &Error{Kind: Limited, Msg: "trackmydeps is limiting requests (429): " + strings.TrimSuffix(serverMessage(raw), ".") + ".", RetryAfter: retryAfter(headers, 0)}
	case status == http.StatusUnauthorized && serverCode(raw) == "token_revoked":
		// An owner revoked it (e.g. when its creator left the organization): the server says so.
		return &Error{Kind: Auth, Msg: "This API token was revoked. Create a new one under Settings, API tokens."}
	case status == http.StatusForbidden && serverCode(raw) == "organization_suspended":
		// The token is fine: an admin suspended its organization, which takes no uploads until support lifts it.
		return &Error{Kind: Auth, Msg: "Your organization is suspended. Contact support."}
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return &Error{Kind: Auth, Msg: "The token was refused: it is invalid, revoked or expired. Create a new one under Settings, API tokens."}
	case status == http.StatusConflict && headers.Get("Retry-After") != "":
		return &Error{Kind: Busy, Msg: serverMessage(raw), RetryAfter: retryAfter(headers, 30*time.Second)}
	case status == http.StatusGone:
		msg := "The server no longer supports this version of the CLI (410): update it, see https://github.com/trackmydeps/cli/releases."
		if said := serverMessage(raw); said != noDetails {
			msg += " The server says: " + said
		}
		return &Error{Kind: Rejected, Msg: msg}
	case status == http.StatusRequestEntityTooLarge:
		packages := 0
		for _, l := range payload.Lockfiles {
			packages += len(l.Packages)
		}
		return &Error{Kind: Rejected, Msg: fmt.Sprintf("The inventory is larger than the server accepts (%d lockfiles, %d packages). Leave out paths with --ignore or the ignore list in .cvemonitor.yml.", len(payload.Lockfiles), packages)}
	case status == http.StatusTooManyRequests || status >= 500:
		return &Error{Kind: Network, Msg: fmt.Sprintf("trackmydeps answered %d: %s", status, serverMessage(raw))}
	default:
		return &Error{Kind: Rejected, Msg: fmt.Sprintf("trackmydeps refused the upload (%d): %s", status, serverMessage(raw))}
	}
}

// serverCode is the machine-readable "code" of a JSON error body, if any.
func serverCode(raw []byte) string {
	var body struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(raw, &body)
	return body.Code
}

const noDetails = "no details"

// serverMessage picks the error text out of a JSON error body.
func serverMessage(raw []byte) string {
	var body struct {
		Error      string `json:"error"`
		Detail     string `json:"detail"`
		Violations []struct {
			PropertyPath string `json:"propertyPath"`
			Title        string `json:"title"`
		} `json:"violations"`
	}
	if json.Unmarshal(raw, &body) == nil {
		if len(body.Violations) > 0 {
			var parts []string
			for _, v := range body.Violations {
				parts = append(parts, strings.TrimSpace(v.PropertyPath+": "+v.Title))
			}
			return strings.Join(parts, "; ")
		}
		if body.Error != "" {
			return body.Error
		}
		if body.Detail != "" {
			return body.Detail
		}
	}
	return noDetails
}
