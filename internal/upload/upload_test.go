package upload

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestRetriesServerErrorsWithBackoff(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/api/agent/uploads" || r.Header.Get("Authorization") != "Bearer cvm_test" || r.Header.Get("User-Agent") != "trackmydeps-cli/test" {
			t.Errorf("unexpected request %s %v", r.URL.Path, r.Header)
		}
		if calls < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"project":{"id":7,"name":"acme/shop","url":"https://x/projects/7"},"stored":true,"summary":{"high":1},"findings":[{"advisoryId":"GHSA-1","priority":"high","ignored":false}]}`))
	}))
	defer server.Close()

	client, slept := testClient(server.URL)
	result, raw, err := client.Send(context.Background(), Payload{})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 3 || !reflect.DeepEqual(*slept, []time.Duration{time.Second, 2 * time.Second}) {
		t.Fatalf("calls %d, slept %v", calls, *slept)
	}
	if result.Project.ID != 7 || result.Findings[0].AdvisoryID != "GHSA-1" || len(raw) == 0 {
		t.Fatalf("got %+v", result)
	}
}

func TestGivesUpAfterThreeRetries(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	client, slept := testClient(server.URL)
	_, _, err := client.Send(context.Background(), Payload{})
	if kind(err) != Network || calls != 4 || len(*slept) != 3 {
		t.Fatalf("err %v, calls %d, slept %v", err, calls, *slept)
	}
}

func TestAuthErrorsAreNotRetriedAndNeverShowTheToken(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	client, _ := testClient(server.URL)
	_, _, err := client.Send(context.Background(), Payload{})
	if kind(err) != Auth || calls != 1 || strings.Contains(err.Error(), "cvm_test") {
		t.Fatalf("err %v, calls %d", err, calls)
	}
}

func TestARevokedTokenSaysSo(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"This API token was revoked. Create a new one under Settings, API tokens.","code":"token_revoked"}`))
	}))
	defer server.Close()

	client, _ := testClient(server.URL)
	_, _, err := client.Send(context.Background(), Payload{})
	if kind(err) != Auth || err.Error() != "This API token was revoked. Create a new one under Settings, API tokens." {
		t.Fatalf("err %v", err)
	}
}

func TestASuspendedOrganizationSaysSoNotThatTheTokenIsBad(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"This organization is suspended: nothing can be changed or uploaded. Contact support.","code":"organization_suspended"}`))
	}))
	defer server.Close()

	client, _ := testClient(server.URL)
	_, _, err := client.Send(context.Background(), Payload{})
	if kind(err) != Auth || err.Error() != "Your organization is suspended. Contact support." {
		t.Fatalf("err %v", err)
	}
}

func TestABusyProjectIsRetriedAfterWhatTheServerSays(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls <= 2 {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"detail":"A scan of this project is running, retry shortly."}`))
			return
		}
		_, _ = w.Write([]byte(`{"project":{"id":1},"summary":{},"findings":[]}`))
	}))
	defer server.Close()

	client, slept := testClient(server.URL)
	if _, _, err := client.Send(context.Background(), Payload{}); err != nil || calls != 3 {
		t.Fatalf("err %v, calls %d", err, calls)
	}
	if len(*slept) != 2 || (*slept)[0] < 30*time.Second || (*slept)[1] <= (*slept)[0] {
		t.Fatalf("slept %v: at least Retry-After, growing", *slept)
	}
}

func TestABusyProjectGivesUpAfterTenMinutes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"detail":"A scan of this project is running, retry shortly."}`))
	}))
	defer server.Close()

	client, slept := testClient(server.URL)
	_, _, err := client.Send(context.Background(), Payload{})
	var total time.Duration
	for _, d := range *slept {
		total += d
	}
	if err == nil || err.Error() != "A scan of this project is running, retry shortly." || total > 10*time.Minute || total < 5*time.Minute {
		t.Fatalf("err %v, waited %v", err, total)
	}
}

func TestRejectionsCarryTheServerMessage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"error":"This organization has reached its limit of 100 agent projects."}`))
	}))
	defer server.Close()

	client, _ := testClient(server.URL)
	_, _, err := client.Send(context.Background(), Payload{})
	if kind(err) != Rejected || !strings.Contains(err.Error(), "limit of 100 agent projects") {
		t.Fatalf("err %v", err)
	}
}

func TestNetworkErrorsAreRetried(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := server.URL
	server.Close()

	client, slept := testClient(url)
	_, _, err := client.Send(context.Background(), Payload{})
	if kind(err) != Network || len(*slept) != 3 || strings.Contains(err.Error(), "cvm_test") {
		t.Fatalf("err %v, slept %v", err, *slept)
	}
}

// TestPayloadHasOnlyTheDocumentedKeys guards what leaves the machine: a new field must be documented first.
func TestPayloadHasOnlyTheDocumentedKeys(t *testing.T) {
	yes := true
	branch := "main"
	kernel := "6.8.0-151-generic"
	payload := Payload{
		Project:   Project{Name: "acme/shop", Branch: &branch},
		Host:      &Host{Kernel: &kernel},
		Lockfiles: []Lockfile{{Path: "package-lock.json", Ecosystem: "npm", Packages: []Package{{Name: "lodash", Version: "4.17.21", IsDev: &yes, Informational: true, Binaries: []string{"lodash"}, Path: "Extern/lodash", Declaration: "GIT_TAG", UncheckedReason: "cmake-variable", Evidence: "strong", EvidenceSources: []string{"lzo_version() = 0x1080"}, Baseline: "3426db05b996481ca31e95fff3734cf23e0f51bc"}}, Toolchains: []string{"GCC 16.2.0"}}},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	lockfile := doc["lockfiles"].([]any)[0].(map[string]any)
	for name, got := range map[string]map[string]any{
		"top":      doc,
		"project":  doc["project"].(map[string]any),
		"host":     doc["host"].(map[string]any),
		"lockfile": lockfile,
		"package":  lockfile["packages"].([]any)[0].(map[string]any),
	} {
		want := map[string][]string{
			"top":      {"host", "lockfiles", "project"},
			"project":  {"branch", "commit", "name"},
			"host":     {"kernel"},
			"lockfile": {"ecosystem", "packages", "path", "toolchains"},
			"package":  {"baseline", "binaries", "declaration", "evidence", "evidenceSources", "informational", "isDev", "isDirect", "name", "path", "uncheckedReason", "version"},
		}[name]
		if keys := sortedKeys(got); !reflect.DeepEqual(keys, want) {
			t.Errorf("%s keys %v, want %v", name, keys, want)
		}
	}
}

// queuedServer answers POST /api/agent/uploads with 202 and the upload's state at its Location: queued for the
// first polls, then states[i] in turn.
func queuedServer(t *testing.T, states ...string) (*httptest.Server, *[]string) {
	t.Helper()
	var seen []string
	polls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer cvm_test" {
			t.Errorf("%s %s without the token", r.Method, r.URL.Path)
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/agent/uploads":
			w.Header().Set("Location", "/api/agent/uploads/0123456789abcdef0123456789abcdef")
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"id":"0123456789abcdef0123456789abcdef","status":"queued"}`))
		case "GET /api/agent/uploads/0123456789abcdef0123456789abcdef":
			if polls >= len(states) {
				t.Fatalf("polled %d times", polls+1)
			}
			w.Header().Set("Retry-After", "3")
			_, _ = w.Write([]byte(states[polls]))
			polls++
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server, &seen
}

func TestAQueuedUploadIsPolledUntilItsFindingsAreReady(t *testing.T) {
	server, seen := queuedServer(t,
		`{"id":"0123456789abcdef0123456789abcdef","status":"queued"}`,
		`{"id":"0123456789abcdef0123456789abcdef","status":"running"}`,
		`{"id":"0123456789abcdef0123456789abcdef","status":"done","result":{"project":{"id":7},"summary":{},"findings":[]}}`,
	)
	client, slept := testClient(server.URL)
	result, raw, err := client.Send(context.Background(), Payload{})
	if err != nil || result.Project.ID != 7 || !strings.HasPrefix(string(raw), `{"project":{"id":7}`) {
		t.Fatalf("result %+v, raw %s, err %v", result, raw, err)
	}
	if want := []time.Duration{2 * time.Second, 3 * time.Second, 3 * time.Second}; !reflect.DeepEqual(*slept, want) {
		t.Fatalf("slept %v, want %v (the server's Retry-After)", *slept, want)
	}
	if len(*seen) != 4 || (*seen)[0] != "POST /api/agent/uploads" {
		t.Fatalf("requests %v", *seen)
	}
}

func TestAFailedUploadIsReportedLikeTheRequestWouldHaveBeen(t *testing.T) {
	server, _ := queuedServer(t, `{"id":"0123456789abcdef0123456789abcdef","status":"failed","httpStatus":502,"error":"The scanner is unavailable."}`)
	client, _ := testClient(server.URL)
	_, _, err := client.Send(context.Background(), Payload{})
	if kind(err) != Network || !strings.Contains(err.Error(), "502: The scanner is unavailable.") {
		t.Fatalf("err %v", err)
	}

	server, _ = queuedServer(t, `{"id":"0123456789abcdef0123456789abcdef","status":"failed","httpStatus":409,"error":"This name is fed by the server command."}`)
	client, _ = testClient(server.URL)
	if _, _, err := client.Send(context.Background(), Payload{}); kind(err) != Rejected || !strings.Contains(err.Error(), "fed by") {
		t.Fatalf("err %v", err)
	}
}

func TestAQueuedUploadIsWaitedForAtMostTheTimeout(t *testing.T) {
	queued := `{"id":"0123456789abcdef0123456789abcdef","status":"running"}`
	server, _ := queuedServer(t, queued, queued, queued, queued)
	client, slept := testClient(server.URL)
	client.Wait = 10 * time.Second
	_, _, err := client.Send(context.Background(), Payload{})
	if kind(err) != Network || !strings.Contains(err.Error(), "--timeout") {
		t.Fatalf("err %v", err)
	}
	if want := []time.Duration{2 * time.Second, 3 * time.Second, 3 * time.Second}; !reflect.DeepEqual(*slept, want) {
		t.Fatalf("slept %v, want %v", *slept, want)
	}
}

// One request, no other route tried, and a message that says what to do.
func TestAMissingOrRetiredUploadRouteIsAClearError(t *testing.T) {
	for status, c := range map[int]struct{ body, want string }{
		http.StatusNotFound: {`<html>not here</html>`, "no TrackMyDeps upload API at this address (404)"},
		http.StatusGone:     {`{"error":"Update the CLI to 0.6.0."}`, "no longer supports this version of the CLI (410): update it, see https://github.com/trackmydeps/cli/releases. The server says: Update the CLI to 0.6.0."},
	} {
		var seen []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = append(seen, r.URL.Path)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(c.body))
		}))
		client, slept := testClient(server.URL)
		_, _, err := client.Send(context.Background(), Payload{})
		server.Close()
		if kind(err) != Rejected || !strings.Contains(err.Error(), c.want) || len(*slept) != 0 || !reflect.DeepEqual(seen, []string{"/api/agent/uploads"}) {
			t.Errorf("%d: err %v, slept %v, requests %v", status, err, *slept, seen)
		}
	}
}

func TestALocationOffTheServerIsNeverFollowed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://elsewhere.example/steal")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"0123456789abcdef0123456789abcdef","status":"queued"}`))
	}))
	defer server.Close()
	client, slept := testClient(server.URL)
	if _, _, err := client.Send(context.Background(), Payload{}); kind(err) != NoResult || len(*slept) != 0 {
		t.Fatalf("err %v, slept %v", err, *slept)
	}
}

func testClient(url string) (*Client, *[]time.Duration) {
	slept := &[]time.Duration{}
	return &Client{URL: url, Token: "cvm_test", UserAgent: "trackmydeps-cli/test", HTTP: NewHTTPClient(), Sleep: func(d time.Duration) { *slept = append(*slept, d) }}, slept
}

func kind(err error) Kind {
	var e *Error
	if !errors.As(err, &e) {
		return -1
	}
	return e.Kind
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// limited answers 429 with each Retry-After in turn, then a complete result.
func limited(t *testing.T, waits ...string) (url string, calls *int) {
	t.Helper()
	calls = new(int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if *calls++; *calls <= len(waits) {
			if waits[*calls-1] != "" {
				w.Header().Set("Retry-After", waits[*calls-1])
			}
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"Too many uploads with this token; try again later."}`))
			return
		}
		_, _ = w.Write([]byte(`{"project":{"id":1},"summary":{},"findings":[]}`))
	}))
	t.Cleanup(server.Close)
	return server.URL, calls
}

func TestARateLimitIsWaitedForAsLongAsTheServerSays(t *testing.T) {
	url, calls := limited(t, "42", "90", "1", "1", "1")
	client, slept := testClient(url)
	var told []string
	client.Notify = func(s string) { told = append(told, s) }
	if _, _, err := client.Send(context.Background(), Payload{}); err != nil || *calls != 6 {
		t.Fatalf("err %v, calls %d", err, *calls)
	}
	if want := []time.Duration{42 * time.Second, 90 * time.Second, time.Second, time.Second, time.Second}; !reflect.DeepEqual(*slept, want) {
		t.Fatalf("slept %v, want %v", *slept, want)
	}
	if len(told) != 5 || !strings.Contains(told[0], "42s") {
		t.Fatalf("told %q", told)
	}
	// A date instead of seconds, as a proxy in front may write it.
	url, _ = limited(t, time.Now().Add(100*time.Second).UTC().Format(http.TimeFormat))
	client, slept = testClient(url)
	if _, _, err := client.Send(context.Background(), Payload{}); err != nil || len(*slept) != 1 || (*slept)[0] < 90*time.Second || (*slept)[0] > 101*time.Second {
		t.Fatalf("err %v, slept %v", err, *slept)
	}
	// Without a Retry-After: the quick retries.
	url, _ = limited(t, "", "")
	client, slept = testClient(url)
	if _, _, err := client.Send(context.Background(), Payload{}); err != nil || !reflect.DeepEqual(*slept, Backoff[:2]) {
		t.Fatalf("err %v, slept %v", err, *slept)
	}
}

func TestARateLimitLongerThanTheTimeoutIsNotWaitedFor(t *testing.T) {
	for _, c := range []struct {
		waits []string
		slept int
	}{
		{[]string{"1800"}, 0},
		{[]string{"40", "30"}, 1}, // together past the minute
		{[]string{"9223372036854775807"}, 0},
		{[]string{"99999999999"}, 0},
	} {
		url, calls := limited(t, c.waits...)
		client, slept := testClient(url)
		client.Wait = time.Minute
		_, _, err := client.Send(context.Background(), Payload{})
		if kind(err) != Network || len(*slept) != c.slept || *calls != len(c.waits) {
			t.Fatalf("%v: err %v, slept %v, calls %d", c.waits, err, *slept, *calls)
		}
		for _, want := range []string{"Too many uploads with this token", "--timeout", "1m0s"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%v: %q lacks %q", c.waits, err, want)
			}
		}
	}
}

func TestPollingRespectsARateLimitToo(t *testing.T) {
	polls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Header().Set("Location", "/api/agent/uploads/a")
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"id":"a","status":"queued"}`))
			return
		}
		if polls++; polls == 1 {
			w.Header().Set("Retry-After", "50")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"id":"a","status":"done","result":{"project":{"id":1},"summary":{},"findings":[]}}`))
	}))
	defer server.Close()
	client, slept := testClient(server.URL)
	if _, _, err := client.Send(context.Background(), Payload{}); err != nil || !reflect.DeepEqual(*slept, []time.Duration{2 * time.Second, 50 * time.Second}) {
		t.Fatalf("err %v, slept %v", err, *slept)
	}
}
