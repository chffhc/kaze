package panel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"kaze/internal/proto"
	"kaze/internal/tunnel"
)

func newTestPanel(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	db, err := openDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s := &Server{
		opt:      Options{DataDir: dir},
		db:       db,
		reads:    db,
		settings: map[string]string{},
		limiter:  newIPLimiter(),
	}
	if err := s.bootstrap(); err != nil {
		t.Fatal(err)
	}
	s.hub = newHub(s)
	return s
}

func doJSON(t *testing.T, h http.Handler, method, path, tok string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestSingleEndLifecycleAndIsolation(t *testing.T) {
	s := newTestPanel(t)
	h := s.routes()

	var admin *User
	admin, err := getUser(s.db, 1)
	if err != nil {
		t.Fatal(err)
	}
	adminTok := s.issueToken(admin)

	// 1. Setup Inbound (public, rev enabled for user single-ends), Official Outbound, Plans & Users.
	_, err = s.db.Exec(`INSERT INTO device_groups(id,name,type,token,ratio,public,config,created_at) VALUES
		(10,'in-pub','in','tok-in',2,1,'{"port_range":"10000-60000","allow_self_reverse":true,"rev_cert_pem":"c","rev_key_pem":"k","rev_cert_pin":"`+tunnel.NewKey()+`","reverse_conns":2}',0),
		(11,'out-off','out','tok-out',3,1,'{"transport":"tls"}',0)`)
	if err != nil {
		t.Fatal(err)
	}
	w := doJSON(t, h, "POST", "/api/admin/plans", adminTok, map[string]any{
		"name": "NoSingle", "price": 0, "traffic": 1 << 30, "days": 30, "max_rules": 5, "max_self_groups": 0,
	})
	if w.Code != 200 {
		t.Fatalf("create plan1: %d %s", w.Code, w.Body.String())
	}
	w = doJSON(t, h, "POST", "/api/admin/plans", adminTok, map[string]any{
		"name": "ProSingle", "price": 0, "traffic": 1 << 30, "days": 30, "max_rules": 5, "max_self_groups": 1,
	})
	if w.Code != 200 {
		t.Fatalf("create plan2: %d %s", w.Code, w.Body.String())
	}

	reg := func(name string) (int64, string) {
		r := doJSON(t, h, "POST", "/api/auth/register", "", map[string]string{"username": name, "password": "password123"})
		if r.Code != 200 {
			t.Fatalf("register %s: %d %s", name, r.Code, r.Body.String())
		}
		var resp struct {
			Token string `json:"token"`
			User  User   `json:"user"`
		}
		json.Unmarshal(r.Body.Bytes(), &resp)
		return resp.User.ID, resp.Token
	}
	uidA, tokA := reg("alice")
	uidB, tokB := reg("bob")

	// Alice buys plan 1 (max_self_groups=0) -> blocked from creating single-end group & standalone rule.
	if w := doJSON(t, h, "POST", "/api/plans/1/buy", tokA, nil); w.Code != 200 {
		t.Fatalf("buy plan 1: %d %s", w.Code, w.Body.String())
	}
	if w := doJSON(t, h, "POST", "/api/single-groups", tokA, map[string]any{"name": "my-sg"}); w.Code != 400 {
		t.Fatalf("expected max_self_groups=0 rejection, got %d", w.Code)
	}
	stKey := tunnel.NewKey()
	if w := doJSON(t, h, "POST", "/api/rules", tokA, map[string]any{
		"in_group": 10, "proto": "tcp", "targets": []string{"8.8.8.8:80"},
		"standalone": map[string]any{"endpoint": "1.2.3.4:8443", "transport": "tls", "key": stKey},
	}); w.Code != 400 {
		t.Fatalf("expected max_self_groups=0 standalone rejection, got %d", w.Code)
	}

	// Alice & Bob buy plan 2 (max_self_groups=1).
	if w := doJSON(t, h, "POST", "/api/plans/2/buy", tokA, nil); w.Code != 200 {
		t.Fatalf("buy plan 2 alice: %d %s", w.Code, w.Body.String())
	}
	if w := doJSON(t, h, "POST", "/api/plans/2/buy", tokB, nil); w.Code != 200 {
		t.Fatalf("buy plan 2 bob: %d %s", w.Code, w.Body.String())
	}

	// Alice creates 1 Mode 1 group (with use_reverse), quota caps at 1.
	w = doJSON(t, h, "POST", "/api/single-groups", tokA, map[string]any{
		"name":   "alice-nat",
		"config": map[string]any{"transport": "tls", "use_reverse": true, "allow_private": true},
	})
	if w.Code != 200 {
		t.Fatalf("create single-group: %d %s", w.Code, w.Body.String())
	}
	var sgResp adminGroupView
	json.Unmarshal(w.Body.Bytes(), &sgResp)
	if sgResp.OwnerID != uidA || sgResp.Ratio != 0 || sgResp.Public || !sgResp.Config.UseReverse || !sgResp.Config.AllowPrivate {
		t.Fatalf("unexpected single group fields: %+v", sgResp)
	}
	if w := doJSON(t, h, "POST", "/api/single-groups", tokA, map[string]any{"name": "second"}); w.Code != 400 {
		t.Fatalf("expected quota cap at 1, got %d", w.Code)
	}

	// Bob is isolated from Alice's group across CRUD, rule creation, and official chain/failover.
	for _, tc := range []struct{ method, path string }{
		{"GET", fmt.Sprintf("/api/single-groups/%d", sgResp.ID)},
		{"PUT", fmt.Sprintf("/api/single-groups/%d", sgResp.ID)},
		{"DELETE", fmt.Sprintf("/api/single-groups/%d", sgResp.ID)},
		{"POST", fmt.Sprintf("/api/single-groups/%d/reset_token", sgResp.ID)},
	} {
		if w := doJSON(t, h, tc.method, tc.path, tokB, map[string]any{"name": "hijack"}); w.Code != 403 {
			t.Fatalf("%s %s by bob expected 403, got %d", tc.method, tc.path, w.Code)
		}
	}
	if w := doJSON(t, h, "POST", "/api/rules", tokB, map[string]any{
		"in_group": 10, "out_group": sgResp.ID, "proto": "tcp", "targets": []string{"8.8.8.8:80"},
	}); w.Code != 400 {
		t.Fatalf("expected bob using alice's group rejected, got %d", w.Code)
	}
	if w := doJSON(t, h, "POST", "/api/admin/groups", adminTok, map[string]any{
		"name": "bad-chain", "type": "chain", "config": map[string]any{"chain_hops": []int64{11, sgResp.ID}},
	}); w.Code != 400 {
		t.Fatalf("expected chain referencing user group rejected, got %d", w.Code)
	}

	// SSRF rejection for private IP literal when inbound group allow_private=false.
	if w := doJSON(t, h, "POST", "/api/rules", tokA, map[string]any{
		"in_group": 10, "proto": "tcp", "targets": []string{"8.8.8.8:80"},
		"standalone": map[string]any{"endpoint": "127.0.0.1:8443", "transport": "tls", "key": stKey},
	}); w.Code != 400 {
		t.Fatalf("expected loopback standalone endpoint rejected, got %d", w.Code)
	}

	// Valid Mode 2 standalone rule + Mode 1 rule for Alice.
	w = doJSON(t, h, "POST", "/api/rules", tokA, map[string]any{
		"name": "st-rule", "in_group": 10, "proto": "tcp", "targets": []string{"8.8.8.8:443"},
		"standalone": map[string]any{"endpoint": "1.2.3.4:8443", "transport": "tls", "key": stKey, "mux": true},
	})
	if w.Code != 200 {
		t.Fatalf("create standalone rule: %d %s", w.Code, w.Body.String())
	}
	var stRule Rule
	json.Unmarshal(w.Body.Bytes(), &stRule)
	if stRule.Standalone == nil || stRule.Standalone.Key != "" || !stRule.Standalone.HasKey {
		t.Fatalf("standalone key should be redacted: %+v", stRule.Standalone)
	}
	// Editing without supplying key preserves the saved key.
	if w := doJSON(t, h, "PUT", fmt.Sprintf("/api/rules/%d", stRule.ID), tokA, map[string]any{
		"name": "st-rule-v2", "in_group": 10, "proto": "tcp", "targets": []string{"8.8.8.8:443"},
		"standalone": map[string]any{"endpoint": "1.2.3.5:8443", "transport": "tls", "mux": true},
	}); w.Code != 200 {
		t.Fatalf("update standalone rule preserving key: %d %s", w.Code, w.Body.String())
	}
	if w := doJSON(t, h, "POST", "/api/rules", tokA, map[string]any{
		"name": "m1-rule", "in_group": 10, "out_group": sgResp.ID, "proto": "tcp", "targets": []string{"127.0.0.1:8080"},
	}); w.Code != 200 {
		t.Fatalf("create mode1 rule: %d %s", w.Code, w.Body.String())
	}

	// Verify Hub inbound/outbound configs (ReverseListen includes Alice's NAT single-end, RestrictEndpoints=true, standalone key negative).
	cfgIn, err := s.hub.buildConfig(10)
	if err != nil {
		t.Fatal(err)
	}
	if cfgIn.Inbound.Reverse == nil || cfgIn.Inbound.Reverse.Groups[sgResp.ID] == "" {
		t.Fatalf("inbound reverse missing user single-end: %+v", cfgIn.Inbound.Reverse)
	}
	if spec := cfgIn.Inbound.Tunnels[standaloneTunnelKey(stRule.ID)]; spec == nil || !spec.Standalone || !spec.RestrictEndpoints || spec.CertPin == "" {
		t.Fatalf("unexpected standalone TunnelSpec: %+v", spec)
	}
	if m1Spec := cfgIn.Inbound.Tunnels[sgResp.ID]; m1Spec == nil || !m1Spec.Reverse || !m1Spec.RestrictEndpoints {
		t.Fatalf("unexpected mode1 TunnelSpec: %+v", m1Spec)
	}
	// Fake an inbound node with -rev-port to inspect OutboundConfig.Reverse for Alice's NAT single-end.
	s.db.Exec(`INSERT INTO nodes(group_id,uid,hostname,ip,connect_host,rev_port,first_seen,last_seen) VALUES(10,'in-1','in1','9.9.9.9','',15000,1,?)`, now())
	cfgOut, err := s.hub.buildConfig(sgResp.ID)
	if err != nil || len(cfgOut.Outbound.Reverse) != 1 || cfgOut.Outbound.Reverse[0].Endpoint != "9.9.9.9:15000" {
		t.Fatalf("unexpected single-end outbound reverse config: err=%v out=%+v", err, cfgOut.Outbound)
	}

	// SelfOutPolicy = 1 ("禁止使用单端") blocks both Mode 1 and Mode 2 dynamically without mutating paused.
	s.db.Exec(`UPDATE device_groups SET config=json_set(config,'$.self_out_policy',1) WHERE id=10`)
	cfgIn, _ = s.hub.buildConfig(10)
	if len(cfgIn.Inbound.Rules) != 0 || (cfgIn.Inbound.Reverse != nil && cfgIn.Inbound.Reverse.Groups[sgResp.ID] != "") {
		t.Fatalf("expected SelfOutPolicy=1 to disable single-end rules & reverse: %+v", cfgIn.Inbound)
	}
	// SelfOutPolicy = 2 ("仅允许单端") rejects direct/official, keeps single-end rules.
	s.db.Exec(`UPDATE device_groups SET config=json_set(config,'$.self_out_policy',2) WHERE id=10`)
	if w := doJSON(t, h, "POST", "/api/rules", tokA, map[string]any{
		"in_group": 10, "out_group": 0, "proto": "tcp", "targets": []string{"8.8.8.8:80"},
	}); w.Code != 400 {
		t.Fatalf("expected SelfOutPolicy=2 to block direct rule, got %d", w.Code)
	}
	cfgIn, _ = s.hub.buildConfig(10)
	if len(cfgIn.Inbound.Rules) != 2 {
		t.Fatalf("expected 2 single-end rules active under SelfOutPolicy=2, got %d", len(cfgIn.Inbound.Rules))
	}

	// Downgrade Alice's max_self_groups to 0: revokes both Mode 1 & Mode 2 rules and reverse cert, preserves paused=0!
	if w := doJSON(t, h, "PUT", fmt.Sprintf("/api/admin/users/%d", uidA), adminTok, map[string]any{"max_self_groups": 0}); w.Code != 200 {
		t.Fatalf("downgrade user: %d %s", w.Code, w.Body.String())
	}
	cfgIn, _ = s.hub.buildConfig(10)
	if len(cfgIn.Inbound.Rules) != 0 || (cfgIn.Inbound.Reverse != nil && cfgIn.Inbound.Reverse.Groups[sgResp.ID] != "") {
		t.Fatalf("expected downgrade to revoke single-end rules & reverse: %+v", cfgIn.Inbound)
	}
	cfgOut, _ = s.hub.buildConfig(sgResp.ID)
	if len(cfgOut.Outbound.Reverse) != 0 || len(cfgOut.Outbound.Rules) != 0 {
		t.Fatalf("expected downgrade to clear outbound reverse & rules: %+v", cfgOut.Outbound)
	}

	// Billing check: Mode 1 (0x exit) & Mode 2 standalone (0x exit) bill only at ingress ratio (2x).
	if err := s.hub.ingest(10, "in-1", &proto.Report{
		Stream: "0123456789abcdef0123456789abcdef", Seq: 1,
		Items: []proto.Traffic{
			{RuleID: stRule.ID, Up: 100, Down: 200},
			{RuleID: stRule.ID + 1, Up: 10, Down: 20},
		},
	}); err != nil {
		t.Fatal(err)
	}
	uA, _ := getUser(s.db, uidA)
	if want := int64((300 + 30) * 2); uA.TrafficUsed != want {
		t.Fatalf("billed traffic = %d, want %d (2x in + 0x exit)", uA.TrafficUsed, want)
	}

	// Deleting Alice cleans up her owned single-end groups.
	if w := doJSON(t, h, "DELETE", fmt.Sprintf("/api/admin/users/%d", uidA), adminTok, nil); w.Code != 200 {
		t.Fatalf("delete user: %d %s", w.Code, w.Body.String())
	}
	var cnt int
	s.db.QueryRow(`SELECT COUNT(*) FROM device_groups WHERE owner_id=?`, uidA).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("user delete left %d owned groups", cnt)
	}
	_ = uidB
}

func TestSingleEndResetTokenAndUserDeleteRollback(t *testing.T) {
	setupCarol := func(t *testing.T) (*Server, http.Handler, string, int64, string, int64) {
		t.Helper()
		s := newTestPanel(t)
		h := s.routes()
		admin, err := getUser(s.db, 1)
		if err != nil {
			t.Fatal(err)
		}
		adminTok := s.issueToken(admin)

		if w := doJSON(t, h, "POST", "/api/admin/plans", adminTok, map[string]any{
			"name": "ProSingle", "price": 0, "traffic": 1 << 30, "days": 30, "max_rules": 5, "max_self_groups": 1,
		}); w.Code != 200 {
			t.Fatalf("create plan: %d %s", w.Code, w.Body.String())
		}
		if _, err := s.db.Exec(`INSERT INTO device_groups(id,name,type,token,ratio,public,config,created_at) VALUES(10,'in-pub','in','tok-in',1,1,'{"port_range":"10000-60000"}',0)`); err != nil {
			t.Fatal(err)
		}
		reg := doJSON(t, h, "POST", "/api/auth/register", "", map[string]string{"username": "carol", "password": "password123"})
		if reg.Code != 200 {
			t.Fatalf("register carol: %d %s", reg.Code, reg.Body.String())
		}
		var regResp struct {
			Token string `json:"token"`
			User  User   `json:"user"`
		}
		json.Unmarshal(reg.Body.Bytes(), &regResp)
		uid, tok := regResp.User.ID, regResp.Token
		if w := doJSON(t, h, "POST", "/api/plans/1/buy", tok, nil); w.Code != 200 {
			t.Fatalf("buy plan: %d %s", w.Code, w.Body.String())
		}
		w := doJSON(t, h, "POST", "/api/single-groups", tok, map[string]any{
			"name":   "carol-out",
			"config": map[string]any{"transport": "tls", "connect_port": 23456},
		})
		if w.Code != 200 {
			t.Fatalf("create single-group: %d %s", w.Code, w.Body.String())
		}
		var sg adminGroupView
		json.Unmarshal(w.Body.Bytes(), &sg)
		if _, err := s.db.Exec(`INSERT INTO nodes(group_id,uid,hostname,ip,tunnel_port,first_seen,last_seen) VALUES(?,?,?,?,?,?,?)`,
			sg.ID, "n1", "h1", "203.0.113.10", 23456, 1, now()); err != nil {
			t.Fatal(err)
		}
		return s, h, adminTok, uid, tok, sg.ID
	}

	t.Run("ResetToken", func(t *testing.T) {
		s, h, _, _, tok, gid := setupCarol(t)
		oldG, err := getGroup(s.db, gid)
		if err != nil {
			t.Fatal(err)
		}
		if len(s.hub.endpoints(oldG)) != 1 {
			t.Fatal("missing initial single-end endpoint")
		}

		// Resetting single-end group token rotates token + tunnel_key, clears node endpoint, and blocks stale hello.
		rw := doJSON(t, h, "POST", fmt.Sprintf("/api/single-groups/%d/reset_token", oldG.ID), tok, nil)
		if rw.Code != 200 {
			t.Fatalf("reset_token: %d %s", rw.Code, rw.Body.String())
		}
		if cc := rw.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("expected Cache-Control=no-store, got %q", cc)
		}
		freshG, err := getGroup(s.db, oldG.ID)
		if err != nil {
			t.Fatal(err)
		}
		if freshG.Token == oldG.Token || len(freshG.Config.TunnelKey) != 64 || freshG.Config.TunnelKey == oldG.Config.TunnelKey || len(s.hub.endpoints(freshG)) != 0 {
			t.Fatalf("reset retained old credentials or advertised endpoint: old=%q fresh=%q eps=%d", oldG.Config.TunnelKey, freshG.Config.TunnelKey, len(s.hub.endpoints(freshG)))
		}
		hello := proto.Hello{UID: "n1", Hostname: "h1"}
		if _, _, err := s.hub.registerNode(oldG, oldG.Token, hello, "203.0.113.10", now(), nil); err == nil {
			t.Fatal("admitted obsolete pending single-end registration")
		}
		if _, _, err := s.hub.registerNode(freshG, freshG.Token, hello, "203.0.113.10", now(), nil); err != nil {
			t.Fatalf("fresh registration failed: %v", err)
		}
		if _, err := s.db.Exec(`UPDATE nodes SET tunnel_port=23456 WHERE group_id=? AND uid='n1'`, freshG.ID); err != nil {
			t.Fatal(err)
		}
		if len(s.hub.endpoints(freshG)) != 1 {
			t.Fatal("fresh single-end registration did not publish endpoint")
		}
	})

	t.Run("UserDeleteRollback", func(t *testing.T) {
		s, h, adminTok, uid, tok, gid := setupCarol(t)
		if w := doJSON(t, h, "POST", "/api/rules", tok, map[string]any{
			"in_group": 10, "out_group": gid, "proto": "tcp", "targets": []string{"8.8.8.8:80"},
		}); w.Code != 200 {
			t.Fatalf("create rule: %d %s", w.Code, w.Body.String())
		}
		if _, err := s.db.Exec(`INSERT INTO traffic_hourly(user_id,hour,up,down,billed) VALUES(?,1,1,1,2)`, uid); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`CREATE TRIGGER fail_single_cleanup BEFORE DELETE ON traffic_hourly BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
			t.Fatal(err)
		}
		if dw := doJSON(t, h, "DELETE", fmt.Sprintf("/api/admin/users/%d", uid), adminTok, nil); dw.Code < 400 {
			t.Fatalf("expected delete to fail under trigger, got %d", dw.Code)
		}
		for query, want := range map[string]int{
			fmt.Sprintf("SELECT COUNT(*) FROM users WHERE id=%d", uid):               1,
			fmt.Sprintf("SELECT COUNT(*) FROM device_groups WHERE owner_id=%d", uid): 1,
			fmt.Sprintf("SELECT COUNT(*) FROM nodes WHERE group_id=%d", gid):         1,
			fmt.Sprintf("SELECT COUNT(*) FROM rules WHERE user_id=%d", uid):          1,
			fmt.Sprintf("SELECT COUNT(*) FROM traffic_hourly WHERE user_id=%d", uid): 1,
		} {
			var got int
			if err := s.db.QueryRow(query).Scan(&got); err != nil || got != want {
				t.Fatalf("rollback check %s: got=%d want=%d err=%v", query, got, want, err)
			}
		}
		if _, err := s.db.Exec(`DROP TRIGGER fail_single_cleanup`); err != nil {
			t.Fatal(err)
		}
		if dw := doJSON(t, h, "DELETE", fmt.Sprintf("/api/admin/users/%d", uid), adminTok, nil); dw.Code != 200 {
			t.Fatalf("delete user after dropping trigger: %d %s", dw.Code, dw.Body.String())
		}
		for query := range map[string]bool{
			fmt.Sprintf("SELECT COUNT(*) FROM users WHERE id=%d", uid):               true,
			fmt.Sprintf("SELECT COUNT(*) FROM device_groups WHERE owner_id=%d", uid): true,
			fmt.Sprintf("SELECT COUNT(*) FROM nodes WHERE group_id=%d", gid):         true,
			fmt.Sprintf("SELECT COUNT(*) FROM rules WHERE user_id=%d", uid):          true,
			fmt.Sprintf("SELECT COUNT(*) FROM traffic_hourly WHERE user_id=%d", uid): true,
		} {
			var got int
			if err := s.db.QueryRow(query).Scan(&got); err != nil || got != 0 {
				t.Fatalf("cleanup check %s: got=%d err=%v", query, got, err)
			}
		}
	})
}
