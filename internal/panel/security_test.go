package panel

import (
	"kaze/internal/proto"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestProxyAttribution(t *testing.T) {
	s := &Server{opt: Options{TrustProxy: true}, proxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}}
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Add("X-Forwarded-For", "203.0.113.1, 198.51.100.4")
	req.Header.Set("X-Real-IP", "203.0.113.2")
	req.RemoteAddr = "192.0.2.10:80"
	if got := s.clientIP(req); got != "198.51.100.4" {
		t.Fatalf("trusted proxy returned %s", got)
	}
	req.RemoteAddr = "192.0.2.20:80"
	if got := s.clientIP(req); got != "192.0.2.20" {
		t.Fatalf("direct request returned %s", got)
	}
}
func TestRegistrationWindowSurvivesCleanup(t *testing.T) {
	l := newIPLimiter()
	l.m["register"] = &window{until: time.Now().Add(7 * time.Minute), n: 5}
	if l.allow("register", 5, 10*time.Minute) {
		t.Fatal("cleanup discarded an active registration limit")
	}
}
func TestAdminUserCreateRollsBackInvalidRole(t *testing.T) {
	s := shopFixture(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/admin/users", strings.NewReader(`{"username":"new-user","password":"fixture-password","role":"invalid"}`))
	s.handleAdminUserCreate(w, r, &User{ID: 1, Role: "admin"})
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
	shopAssertInt(t, s, "SELECT COUNT(*) FROM users WHERE username='new-user'", 0)
}

func TestProxyChainWalk(t *testing.T) {
	s := &Server{opt: Options{TrustProxy: true}, proxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	for _, tc := range []struct {
		name  string
		lines []string
		want  string
	}{
		{"no header", nil, "192.0.2.10"},
		{"trusted chain", []string{"203.0.113.1, 192.0.2.11", "::ffff:192.0.2.12"}, "203.0.113.1"},
		{"untrusted hop", []string{"192.0.2.99, 198.51.100.4, 192.0.2.11"}, "198.51.100.4"},
		{"malformed hop", []string{"203.0.113.1, unknown", "192.0.2.11"}, "192.0.2.11"},
		{"empty field", []string{"203.0.113.1,", "192.0.2.11"}, "192.0.2.11"},
		{"zone", []string{"fe80::1%lo"}, "192.0.2.10"},
		{"all trusted", []string{"192.0.2.11, 192.0.2.12"}, "192.0.2.11"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = "192.0.2.10:80"
			for _, line := range tc.lines {
				req.Header.Add("X-Forwarded-For", line)
			}
			if got := s.clientIP(req); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestResetInvalidatesPendingHelloAndEndpoints(t *testing.T) {
	s := shopFixture(t)
	shopExec(t, s, `INSERT INTO device_groups(id,name,type,token,config,created_at) VALUES(8,'exit','out','old','{"connect_host":"gateway.example","connect_port":443,"tunnel_key":"old-key"}',0)`)
	g, err := getGroup(s.db, 8)
	if err != nil {
		t.Fatal(err)
	}
	shopExec(t, s, `INSERT INTO nodes(group_id,uid,hostname,ip,first_seen,last_seen) VALUES(8,'fixture','fixture','127.0.0.1',0,?)`, now())
	if len(s.hub.endpoints(g)) != 1 {
		t.Fatal("missing initial endpoint")
	}
	req := httptest.NewRequest("POST", "/", nil)
	req.SetPathValue("id", "8")
	w := httptest.NewRecorder()
	s.handleAdminGroupResetToken(w, req, &User{Role: "admin"})
	if w.Code != 200 {
		t.Fatalf("reset status %d", w.Code)
	}
	fresh, err := getGroup(s.db, 8)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Token == g.Token || len(fresh.Config.TunnelKey) != 64 || fresh.Config.TunnelKey == g.Config.TunnelKey || len(s.hub.endpoints(fresh)) != 0 {
		t.Fatal("reset retained old credentials or advertised endpoint")
	}
	hello := proto.Hello{UID: "fixture", Hostname: "fixture"}
	if _, _, err := s.hub.registerNode(g, g.Token, hello, "127.0.0.1", now(), nil); err == nil {
		t.Fatal("admitted obsolete pending registration")
	}
	if _, _, err := s.hub.registerNode(fresh, fresh.Token, hello, "127.0.0.1", now(), nil); err != nil {
		t.Fatal(err)
	}
	if len(s.hub.endpoints(fresh)) != 1 {
		t.Fatal("new registration did not publish endpoint")
	}
}

func TestNodeAuthenticationStoreUnavailable(t *testing.T) {
	s := shopFixture(t)
	s.db.Close()
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer fixture")
	w := httptest.NewRecorder()
	s.hub.serveWS(w, r)
	if w.Code != 503 {
		t.Errorf("store failure returned %d", w.Code)
	}
}

func TestRuleErrorVisibility(t *testing.T) {
	h := newHub(nil)
	h.conns["node"] = &nodeConn{hello: proto.Hello{Hostname: "private-host"}, ruleErrors: map[int64]string{1: "private-target"}, skipped: map[int64]string{2: "version too old"}}
	if got := h.ruleErrors(false); got[1] == "" || strings.Contains(got[1], "private") || got[2] != "version too old" {
		t.Fatal(got)
	}
	if got := h.ruleErrors(true)[1]; !strings.Contains(got, "private-target") || !strings.Contains(got, "private-host") {
		t.Fatal(got)
	}
}

func TestDeleteUserRollsBackPartialCleanup(t *testing.T) {
	s := shopFixture(t)
	shopExec(t, s, `INSERT INTO traffic_hourly(user_id,hour,up,down,billed) VALUES(1,1,1,1,2)`)
	shopExec(t, s, `CREATE TRIGGER fail_cleanup BEFORE DELETE ON traffic_hourly BEGIN SELECT RAISE(ABORT,'fixture'); END`)
	r := httptest.NewRequest("DELETE", "/", nil)
	r.SetPathValue("id", "1")
	w := httptest.NewRecorder()
	s.handleAdminUserDelete(w, r, &User{ID: 2, Role: "admin"})
	if w.Code < 400 {
		t.Fatal("delete reported success")
	}
	shopAssertInt(t, s, "SELECT COUNT(*) FROM users WHERE id=1", 1)
	shopAssertInt(t, s, "SELECT COUNT(*) FROM traffic_hourly WHERE user_id=1", 1)
}
