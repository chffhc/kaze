package panel

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"kaze/internal/proto"
	"kaze/internal/relay"
	"kaze/internal/tunnel"
)

func normalizeSingleGroup(in *groupInput, old *Group, allowPrivateIP bool) error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len([]rune(in.Name)) > 64 {
		return errors.New("名称不能为空且不超过 64 个字符")
	}
	in.Type = proto.RoleOut
	in.Ratio = 0
	in.Public = false
	useReverse := in.Config.UseReverse
	c, err := normalizeOutGroup(&in.Config, old)
	if err != nil {
		return err
	}
	c.FailoverGroup = 0
	c.UseReverse = useReverse && !c.CDN
	if c.ConnectHost != "" {
		if net.ParseIP(c.ConnectHost) == nil && !hostRe.MatchString(c.ConnectHost) {
			return errors.New("连接地址格式无效")
		}
		if !allowPrivateIP {
			if ip, err := netip.ParseAddr(c.ConnectHost); err == nil && relay.RestrictedAddr(ip) {
				return errors.New("连接地址不能为内网或本机 IP")
			}
		}
	}
	in.Config = c
	return nil
}

func (s *Server) singleGroupDetails(w http.ResponseWriter, r *http.Request, u *User) *Group {
	g, err := getGroup(s.reader(), pathID(r))
	if err != nil {
		s.dbErr(w, err)
		return nil
	}
	if g.OwnerID != u.ID {
		s.fail(w, http.StatusForbidden, "无权操作该自备单端组")
		return nil
	}
	return g
}

func (s *Server) handleSingleGroups(w http.ResponseWriter, r *http.Request, u *User) {
	policy, err := loadRulePolicy(s.reader())
	if err != nil {
		s.dbErr(w, err)
		return
	}
	revSupported := false
	for _, g := range s.accessibleFrom(s.reader(), policy.all, u) {
		if g.Type == proto.RoleIn && g.Config.AllowSelfReverse && g.Config.RevCertPEM != "" {
			revSupported = true
			break
		}
	}
	rows, err := s.reader().Query(`SELECT `+groupCols+` FROM device_groups WHERE owner_id=? ORDER BY id`, u.ID)
	if err != nil {
		s.dbErr(w, err)
		return
	}
	defer rows.Close()
	var groups []*Group
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			s.dbErr(w, err)
			return
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		s.dbErr(w, err)
		return
	}
	nodes, err := listNodes(s.reader(), `WHERE group_id IN (SELECT id FROM device_groups WHERE owner_id=?)`, u.ID)
	if err != nil {
		s.dbErr(w, err)
		return
	}
	ruleCount := map[int64]int{}
	if rcRows, err := s.reader().Query(`SELECT out_group, COUNT(*) FROM rules WHERE user_id=? AND out_group<>0 GROUP BY out_group`, u.ID); err == nil {
		for rcRows.Next() {
			var id int64
			var n int
			rcRows.Scan(&id, &n)
			ruleCount[id] = n
		}
		rcRows.Close()
	}

	type singleNodeView struct {
		*Node
		NodeStatus
		Outdated bool `json:"outdated"`
	}
	type singleGroupView struct {
		*Group
		WithinQuota bool             `json:"within_quota"`
		Online      int              `json:"online"`
		NodeCount   int              `json:"node_count"`
		RuleCount   int              `json:"rule_count"`
		Nodes       []singleNodeView `json:"nodes"`
	}
	byGroupNodes := map[int64][]singleNodeView{}
	for _, n := range nodes {
		byGroupNodes[n.GroupID] = append(byGroupNodes[n.GroupID], singleNodeView{
			Node: n, NodeStatus: s.hub.status(n.GroupID, n.UID), Outdated: !versionAtLeast(n.Version, proto.Version),
		})
	}
	online := s.hub.onlineCount()
	out := make([]singleGroupView, 0, len(groups))
	for _, g := range groups {
		g.Token = ""
		g.Config.TunnelKey, g.Config.KeyPEM, g.Config.RevKeyPEM = "", "", ""
		ns := byGroupNodes[g.ID]
		if ns == nil {
			ns = []singleNodeView{}
		}
		out = append(out, singleGroupView{
			Group:       g,
			WithinQuota: u.IsAdmin() || policy.selfWithinQuota[g.ID],
			Online:      online[g.ID],
			NodeCount:   len(ns),
			RuleCount:   ruleCount[g.ID],
			Nodes:       ns,
		})
	}
	s.ok(w, H{
		"groups":            out,
		"max_self_groups":   u.MaxSelfGroups,
		"self_group_count":  u.SelfGroupCount,
		"active":            u.Active(),
		"is_admin":          u.IsAdmin(),
		"reverse_supported": revSupported,
	})
}

func (s *Server) handleSingleGroupDetails(w http.ResponseWriter, r *http.Request, u *User) {
	g := s.singleGroupDetails(w, r, u)
	if g == nil {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.ok(w, adminGroupView{Group: g, InstallCmd: s.installCmd(r, g)})
}

func (s *Server) handleSingleGroupCreate(w http.ResponseWriter, r *http.Request, u *User) {
	s.ruleMu.Lock()
	defer s.ruleMu.Unlock()
	freshUser, err := getUser(s.reader(), u.ID)
	if err != nil {
		s.dbErr(w, err)
		return
	}
	if !freshUser.Active() {
		s.fail(w, 400, "账号当前不可用(未购买套餐、已到期或流量用尽)")
		return
	}
	if !freshUser.IsAdmin() && freshUser.SelfGroupCount >= freshUser.MaxSelfGroups {
		if freshUser.MaxSelfGroups == 0 {
			s.fail(w, 400, "当前套餐不支持自备单端设备组")
		} else {
			s.fail(w, 400, fmt.Sprintf("自备单端设备组已达上限(%d 个)", freshUser.MaxSelfGroups))
		}
		return
	}
	var in groupInput
	in.Config.Mux = true
	in.Config.AllowPrivate = true
	if err := bind(r, &in); err != nil {
		s.fail(w, 400, err.Error())
		return
	}
	if err := normalizeSingleGroup(&in, nil, freshUser.IsAdmin()); err != nil {
		s.fail(w, 400, err.Error())
		return
	}
	cj, _ := json.Marshal(&in.Config)
	res, err := s.db.Exec(`INSERT INTO device_groups(owner_id,name,type,token,ratio,public,sort,note,config,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		freshUser.ID, in.Name, proto.RoleOut, randHex(20), 0, 0, 0, in.Note, string(cj), now())
	if err != nil {
		s.dbErr(w, err)
		return
	}
	id, _ := res.LastInsertId()
	g, err := getGroup(s.reader(), id)
	if err != nil {
		s.dbErr(w, err)
		return
	}
	s.hub.Dirty()
	s.ok(w, adminGroupView{Group: g, InstallCmd: s.installCmd(r, g)})
}

func (s *Server) handleSingleGroupUpdate(w http.ResponseWriter, r *http.Request, u *User) {
	s.ruleMu.Lock()
	defer s.ruleMu.Unlock()
	old := s.singleGroupDetails(w, r, u)
	if old == nil {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	var in groupInput
	if err != nil || json.Unmarshal(body, &in) != nil {
		s.fail(w, 400, "请求格式错误")
		return
	}
	if err := normalizeSingleGroup(&in, keyMaterialBase(old, body), u.IsAdmin()); err != nil {
		s.fail(w, 400, err.Error())
		return
	}
	cj, _ := json.Marshal(&in.Config)
	if _, err := s.db.Exec(`UPDATE device_groups SET name=?,note=?,config=? WHERE id=? AND owner_id=?`,
		in.Name, in.Note, string(cj), old.ID, u.ID); err != nil {
		s.dbErr(w, err)
		return
	}
	s.hub.Dirty()
	s.ok(w, H{"ok": true})
}

func (s *Server) handleSingleGroupDelete(w http.ResponseWriter, r *http.Request, u *User) {
	s.ruleMu.Lock()
	defer s.ruleMu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		s.dbErr(w, err)
		return
	}
	defer tx.Rollback()
	old, err := getGroup(tx, pathID(r))
	if err != nil {
		s.dbErr(w, err)
		return
	}
	if old.OwnerID != u.ID {
		s.fail(w, http.StatusForbidden, "无权操作该自备单端组")
		return
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM rules WHERE out_group=?`, old.ID).Scan(&n); err != nil {
		s.dbErr(w, err)
		return
	}
	if n > 0 && r.URL.Query().Get("force") != "1" {
		s.fail(w, http.StatusConflict, fmt.Sprintf("该自备单端组下还有 %d 条规则,确认后将一并删除", n))
		return
	}
	if _, err := tx.Exec(`DELETE FROM rules WHERE out_group=?`, old.ID); err != nil {
		s.dbErr(w, err)
		return
	}
	if _, err := tx.Exec(`DELETE FROM nodes WHERE group_id=?`, old.ID); err != nil {
		s.dbErr(w, err)
		return
	}
	if _, err := tx.Exec(`DELETE FROM device_groups WHERE id=? AND owner_id=?`, old.ID, u.ID); err != nil {
		s.dbErr(w, err)
		return
	}
	s.hub.kickGroup(old.ID)
	if err := tx.Commit(); err != nil {
		s.dbErr(w, err)
		return
	}
	s.hub.Dirty()
	s.ok(w, H{"ok": true})
}

func (s *Server) handleSingleGroupResetToken(w http.ResponseWriter, r *http.Request, u *User) {
	s.ruleMu.Lock()
	defer s.ruleMu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		s.dbErr(w, err)
		return
	}
	defer tx.Rollback()
	g, err := getGroup(tx, pathID(r))
	if err != nil {
		s.dbErr(w, err)
		return
	}
	if g.OwnerID != u.ID {
		s.fail(w, http.StatusForbidden, "无权操作该自备单端组")
		return
	}
	g.Token = randHex(20)
	if err := tx.QueryRow(`UPDATE device_groups SET token=?, config=json_set(config,'$.tunnel_key',?) WHERE id=? AND owner_id=? RETURNING token`,
		g.Token, tunnel.NewKey(), g.ID, u.ID).Scan(&g.Token); err != nil {
		s.dbErr(w, err)
		return
	}
	if _, err := tx.Exec(`UPDATE nodes SET ip='',connect_host='',tunnel_port=0,rev_port=0 WHERE group_id=?`, g.ID); err != nil {
		s.dbErr(w, err)
		return
	}
	s.hub.kickGroup(g.ID)
	if err := tx.Commit(); err != nil {
		s.dbErr(w, err)
		return
	}
	s.hub.Dirty()
	w.Header().Set("Cache-Control", "no-store")
	s.ok(w, H{"token": g.Token, "install_cmd": s.installCmd(r, g)})
}

func (s *Server) handleSingleNodeDelete(w http.ResponseWriter, r *http.Request, u *User) {
	s.ruleMu.Lock()
	defer s.ruleMu.Unlock()
	g := s.singleGroupDetails(w, r, u)
	if g == nil {
		return
	}
	nodeID, _ := strconv.ParseInt(r.PathValue("nodeId"), 10, 64)
	var gid int64
	var uid string
	if err := s.reader().QueryRow(`SELECT group_id, uid FROM nodes WHERE id=?`, nodeID).Scan(&gid, &uid); err != nil {
		s.dbErr(w, err)
		return
	}
	if gid != g.ID {
		s.fail(w, http.StatusForbidden, "无权操作该机器")
		return
	}
	if s.hub.status(gid, uid).Online {
		s.fail(w, 400, "节点仍在线,请先在机器上停止节点端再移除")
		return
	}
	if _, err := s.db.Exec(`DELETE FROM nodes WHERE id=? AND group_id=?`, nodeID, g.ID); err != nil {
		s.dbErr(w, err)
		return
	}
	s.hub.Dirty()
	s.ok(w, H{"ok": true})
}
