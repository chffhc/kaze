package panel

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"kaze/internal/proto"
	"kaze/internal/relay"
	"kaze/internal/tunnel"
)

// The same owner policy is applied to proposed rules and to copies of stored
// rules. Never persist a runtime rejection as a manual pause.
type rulePolicy struct {
	nodeIPs         map[int64][]netip.Addr
	all             []*Group
	groups          groupSet
	plans           map[int64][]int64
	selfWithinQuota map[int64]bool // user single-end group ID -> within owner's max_self_groups
	selfActive      map[int64]bool // user single-end group ID -> owner active && within quota
	selfOwners      map[int64]*User
}

// Only rules targeting their own listen port need advertised addresses at dial time.
func (p *rulePolicy) loopTargets(r *Rule) []netip.AddrPort {
	for _, t := range r.Targets {
		_, port, err := net.SplitHostPort(t)
		if err != nil {
			continue
		}
		num, e := strconv.Atoi(port)
		if e != nil || num != r.ListenPort {
			continue
		}
		var blocked []netip.AddrPort
		if g := p.groups[r.InGroup]; g != nil {
			if ip, e := netip.ParseAddr(g.Config.DisplayHost); e == nil {
				blocked = append(blocked, netip.AddrPortFrom(ip.Unmap(), uint16(num)))
			}
		}
		for _, ip := range p.nodeIPs[r.InGroup] {
			blocked = append(blocked, netip.AddrPortFrom(ip, uint16(num)))
		}
		return blocked
	}
	return nil
}

func loadRulePolicy(q dbq) (*rulePolicy, error) {
	groups, err := listGroups(q)
	if err != nil {
		return nil, err
	}
	plans, err := listPlans(q, true)
	if err != nil {
		return nil, err
	}
	p := &rulePolicy{
		all:             groups,
		groups:          toGroupSet(groups),
		plans:           make(map[int64][]int64, len(plans)),
		selfWithinQuota: map[int64]bool{},
		selfActive:      map[int64]bool{},
		selfOwners:      map[int64]*User{},
	}
	for _, plan := range plans {
		p.plans[plan.ID] = plan.Groups
	}
	rows, err := q.Query(`SELECT g.id, g.owner_id, u.role, u.plan_id, u.max_self_groups,
		(CASE WHEN `+activeUserSQL+` THEN 1 ELSE 0 END)
		FROM device_groups g JOIN users u ON u.id=g.owner_id
		WHERE g.owner_id>0 ORDER BY g.owner_id, g.id`, now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[int64]int{}
	for rows.Next() {
		var gid, oid int64
		var role string
		var planID int64
		var maxSelf int
		var active bool
		if err := rows.Scan(&gid, &oid, &role, &planID, &maxSelf, &active); err != nil {
			return nil, err
		}
		counts[oid]++
		owner := p.selfOwners[oid]
		if owner == nil {
			owner = &User{ID: oid, Role: role, PlanID: planID, MaxSelfGroups: maxSelf}
			p.selfOwners[oid] = owner
		}
		within := owner.IsAdmin() || counts[oid] <= maxSelf
		if within {
			p.selfWithinQuota[gid] = true
			if active {
				p.selfActive[gid] = true
			}
		}
	}
	return p, rows.Err()
}

// reverseAllowed 报告入口组 in 是否允许出口组 out 通过反向隧道拨入。
func (p *rulePolicy) reverseAllowed(ig, og *Group) bool {
	if ig == nil || og == nil || ig.Type != proto.RoleIn || og.Type != proto.RoleOut ||
		og.Config.CDN || ig.Config.RevCertPEM == "" || ig.Config.RevCertPin == "" {
		return false
	}
	if og.OwnerID == 0 {
		return matchGroupList(ig.Config.ReverseGroups, og.ID)
	}
	if !ig.Config.AllowSelfReverse || ig.Config.SelfOutPolicy == 1 || !og.Config.UseReverse || !p.selfActive[og.ID] {
		return false
	}
	owner := p.selfOwners[og.OwnerID]
	return owner != nil && (owner.IsAdmin() || ig.Public || containsID(p.plans[owner.PlanID], ig.ID))
}
func rulePortRanges(g *Group) [][2]int {
	ranges, _ := parsePortRange(g.Config.PortRange)
	if len(ranges) == 0 {
		return [][2]int{{10000, 60000}}
	}
	return ranges
}
func (p *rulePolicy) authorize(owner *User, r *Rule) error {
	allowed := func(g *Group, role string) bool {
		return g != nil && g.OwnerID == 0 && g.Type == role && (owner.IsAdmin() || g.Public || containsID(p.plans[owner.PlanID], g.ID))
	}
	ig := p.groups[r.InGroup]
	if !allowed(ig, proto.RoleIn) {
		return errors.New("入口组不存在或无权使用")
	}
	if ig.Config.DisplayHost != "" {
		for _, target := range r.Targets {
			host, port, err := net.SplitHostPort(target)
			if err == nil && port == strconv.Itoa(r.ListenPort) && strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(ig.Config.DisplayHost, ".")) {
				return errors.New("目标指向入口自身监听端口")
			}
		}
	}
	if !owner.IsAdmin() && r.TLSMode != proto.TLSModeChild && r.ListenPort != 0 && !portInRange(rulePortRanges(ig), r.ListenPort) {
		return fmt.Errorf("监听端口需在 %s 范围内", ig.Config.PortRange)
	}
	if !owner.IsAdmin() && r.TLSMode != proto.TLSModeParent {
		if ig.Config.TLSInboundPolicy == 1 && r.TLSMode == "" {
			return errors.New("该入口组只允许 TLS 入站规则")
		}
		if ig.Config.TLSInboundPolicy == 2 && r.TLSMode != proto.TLSModeChild {
			return errors.New("该入口组只允许 TLS 子规则")
		}
	}
	if r.TLSMode != "" {
		if containsStr(ig.Config.BlockedProtocols, "tls") {
			return errors.New("入口组屏蔽了 TLS")
		}
		for _, name := range r.TLS.SNI {
			if (len(ig.Config.AllowedHosts) > 0 && !suffixMatch(name, ig.Config.AllowedHosts)) || suffixMatch(name, ig.Config.BlockedHosts) {
				return fmt.Errorf("入口组不允许 SNI %s", name)
			}
		}
	}
	if r.TLSMode == proto.TLSModeParent {
		if !owner.IsAdmin() {
			return errors.New("共享 TLS 端口仅限管理员持有")
		}
		return nil
	}
	if ig.Config.DisableUDP {
		if r.Proto == "udp" {
			return errors.New("该入口组已禁用 UDP")
		}
		r.Proto = "tcp"
	}
	if r.Standalone != nil && r.Standalone.Endpoint != "" {
		if ig.Config.DirectMode == 2 {
			return errors.New("该入口组只允许直接转发")
		}
		if ig.Config.SelfOutPolicy == 1 && !owner.IsAdmin() {
			return errors.New("该入口组不允许使用独立单端")
		}
		if !owner.IsAdmin() && owner.MaxSelfGroups <= 0 {
			return errors.New("当前套餐不支持单端转发")
		}
		if !ig.Config.AllowPrivate && !owner.IsAdmin() {
			if host, _, err := net.SplitHostPort(r.Standalone.Endpoint); err == nil {
				if ip, err := netip.ParseAddr(host); err == nil && relay.RestrictedAddr(ip) {
					return errors.New("单端地址不能为内网或本机 IP")
				}
			}
		}
		if !tunnel.ValidTransport(r.Standalone.Transport) {
			return errors.New("独立单端传输层无效")
		}
		if _, err := tunnel.DeriveKeys(r.Standalone.Key); err != nil {
			return errors.New("独立单端密钥无效")
		}
		return nil
	}
	if r.OutGroup == 0 {
		if ig.Config.SelfOutPolicy == 2 && !owner.IsAdmin() {
			return errors.New("该入口组只允许使用单端")
		}
		if ig.Config.DirectMode == 1 && !owner.IsAdmin() {
			return errors.New("该入口组不允许直接转发,请选择出口组")
		}
		return nil
	}
	if ig.Config.DirectMode == 2 {
		return errors.New("该入口组只允许直接转发")
	}
	og := p.groups[r.OutGroup]
	if og != nil && og.OwnerID != 0 {
		if og.Type != proto.RoleOut || og.OwnerID != owner.ID {
			return errors.New("出口组不存在或无权使用")
		}
		if ig.Config.SelfOutPolicy == 1 && !owner.IsAdmin() {
			return errors.New("该入口组不允许使用自备单端")
		}
		if !owner.IsAdmin() && (owner.MaxSelfGroups <= 0 || !p.selfWithinQuota[og.ID]) {
			return errors.New("自备单端设备组超出当前套餐上限")
		}
		if og.Config.UseReverse && !ig.Config.AllowSelfReverse {
			return errors.New("该入口组未开启用户自备单端反向隧道接入")
		}
		if !ig.Config.AllowPrivate && !owner.IsAdmin() && og.Config.ConnectHost != "" {
			if ip, err := netip.ParseAddr(og.Config.ConnectHost); err == nil && relay.RestrictedAddr(ip) {
				return errors.New("单端连接地址不能为内网或本机 IP")
			}
		}
		return nil
	}
	if ig.Config.SelfOutPolicy == 2 && !owner.IsAdmin() {
		return errors.New("该入口组只允许使用单端")
	}
	if !allowed(og, proto.RoleOut) && !allowed(og, proto.RoleChain) {
		return errors.New("出口组不存在或无权使用")
	}
	if _, _, ok := p.groups.hops(r.OutGroup); !ok {
		return errors.New("出口组配置不完整")
	}
	if len(ig.Config.AllowedOut) > 0 && !containsID(ig.Config.AllowedOut, r.OutGroup) {
		return errors.New("该入口组不允许使用所选出口组")
	}
	return nil
}

const ruleWithinQuotaSQL = `(u.role='admin' OR (SELECT COUNT(*) FROM rules earlier
	WHERE earlier.user_id=r.user_id AND earlier.id<=r.id)<=u.max_rules)`

type tlsParentState struct {
	id     int64
	usable bool
}

func (p *rulePolicy) tlsParents(q dbq) (map[[2]int64]tlsParentState, error) {
	rows, err := q.Query(`SELECT `+ruleCols+`,u.role,u.plan_id,(CASE WHEN `+activeUserSQL+` THEN 1 ELSE 0 END)
		FROM rules r JOIN users u ON u.id=r.user_id WHERE r.tls_mode='parent'`, now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[[2]int64]tlsParentState)
	for rows.Next() {
		var owner User
		var active bool
		r, err := scanRule(rows, &owner.Role, &owner.PlanID, &active)
		if err != nil {
			return nil, err
		}
		result[r.parentKey()] = tlsParentState{id: r.ID, usable: active && !r.Paused && p.authorize(&owner, r) == nil}
	}
	return result, rows.Err()
}

func (r *Rule) parentKey() [2]int64 { return [2]int64{r.InGroup, int64(r.ListenPort)} }
