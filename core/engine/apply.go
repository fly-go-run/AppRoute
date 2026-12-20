package engine

import (
	"errors"
	"reflect"
)

// applyBeforeSwap is a test hook called right before the new configuration is published.
var applyBeforeSwap func()

// applyFault is a test hook at the same point that can refuse the candidate: the last place an Apply can fail, after
// everything was made ready and before anything is published.
var applyFault func() error

// ApplyResult is what Apply reports besides success.
type ApplyResult struct {
	// MissingTargets are the app-policy targets that name no group or node; those policies route to REJECT.
	MissingTargets []string `json:"missingTargets,omitempty"`
	// GroupIssues are the profile groups without members or with a filter that did nothing.
	GroupIssues []GroupIssue `json:"groupIssues,omitempty"`
	// Chains is the status of the profile's chains (a problem means dials through that landing node fail).
	Chains []ChainStatus `json:"chains,omitempty"`
	// RuleSets is the status of every rule set after the apply.
	RuleSets []RuleSetStatus `json:"ruleSets,omitempty"`
	// Subscriptions is the status of every subscription after the apply (never a URL).
	Subscriptions []SubscriptionStatus `json:"subscriptions,omitempty"`
	// DNSAtNextStart: the profile's systemDNSDomains changed; the resolver reads them at start only.
	GEOMigrations  []GEOMigration `json:"geoMigrations,omitempty"`
	DNSAtNextStart bool           `json:"dnsAtNextStart,omitempty"`
}

// Apply replaces the running core's nodes, rules and profile in one validated step. Everything that can fail runs
// before anything is swapped, so on error the running version stays; it generalises the incremental UpdateNodes and
// Reload (which are wrappers over it); it never rebuilds every node, drops the selections or suspends the tunnel.
//
//   - Only the rules changed (same nodes, same groups): groups and rule-set providers are kept.
//   - Nodes or the group structure changed: the groups are rebuilt (they hold their member objects), nodes whose
//     definition did not change keep their objects and connections, and each select group's choice is restored
//     when still valid, else its initial.
//   - A rule-set provider is reused when its whole definition is equal; a new one is started on a local file that
//     parses (the cache, or the bundled snapshot for a built-in set); a retired one, and those of a failed
//     candidate, are closed. A set without usable local data rejects the candidate (ErrNoRuleSetData).
//   - systemDNSDomains (the resolver's name-server policy) is read at start: a change is reported, not applied.
//   - Subscriptions (subscriptions.go): a subscription that is new to the core is downloaded and parsed first, before
//     anything else (outside the engine's mutex); a failure rejects the whole candidate with the reason. A subscription
//     the profile no longer lists is retired with its cache. Existing sources keep the nodes they published.
//
// The URLs in the profile's subscriptions come from the provider configuration (secretURLs); Apply keeps the current
// ones, ApplyWithSecrets replaces them.
func Apply(shareLinks, rules, profile string) (ApplyResult, error) {
	return ApplyWithSecrets(shareLinks, rules, profile, nil)
}

// ApplyWithSecrets is Apply with new secretURLs (nil keeps the current ones, an empty map clears them).
func ApplyWithSecrets(shareLinks, rules, profile string, secrets map[string]string) (ApplyResult, error) {
	return applyWithSecrets(shareLinks, rules, profile, secrets, nil)
}

func applyWithSecrets(shareLinks, rules, profile string, secrets map[string]string, publishStrict func()) (ApplyResult, error) {
	prepared, err := PrepareApply(shareLinks, rules, profile, secrets)
	if err != nil {
		return ApplyResult{}, err
	}
	prepared.input.publishStrict = publishStrict
	return prepared.Commit()
}

// PreparedApply owns the temporary downloads until Commit or Discard. The
// caller must serialize these two operations and validate its session before
// Commit if the engine can restart during the download.
type PreparedApply struct {
	input *applyInput
}

// PrepareApply performs the blocking part of ApplyWithSecrets. The Android
// service can keep serving the previous configuration or stop while it waits.
func PrepareApply(shareLinks, rules, profile string, secrets map[string]string) (*PreparedApply, error) {
	prof, err := ParseProfile(profile)
	if err != nil {
		return nil, err
	}
	migrated, _, err := migrateRawGEO(Options{Rules: rules, Profile: profile}, prof)
	if err != nil {
		return nil, err
	}
	profile = migrated.Profile
	prefetched, err := prefetchSubscriptions(profile, secrets)
	if err != nil {
		return nil, err
	}
	// Rule sets new to the core are downloaded before the lock too (the first import of a Clash file brings them).
	if err := prefetchRuleSets(profile, secrets); err != nil {
		for _, s := range prefetched {
			s.stop()
		}
		return nil, err
	}
	return &PreparedApply{input: &applyInput{shareLinks: shareLinks, rules: rules, profile: profile, secrets: secrets, prefetched: prefetched}}, nil
}

func (p *PreparedApply) Discard() {
	if p.input != nil {
		for _, s := range p.input.prefetched {
			s.stop()
		}
		p.input = nil
	}
}

func (p *PreparedApply) Commit() (ApplyResult, error) {
	return p.CommitWithDocument(nil)
}

// CommitWithDocument installs the staged file after validation and before
// publishing routes. The callback only renames a file and must not reenter.
func (p *PreparedApply) CommitWithDocument(install func() error) (ApplyResult, error) {
	if p.input == nil {
		return ApplyResult{}, errors.New("configuration already consumed")
	}
	in := p.input
	in.installDocument = install
	p.input = nil
	mu.Lock()
	defer mu.Unlock()
	return applyInputLocked(*in)
}

func applyLocked(shareLinks, rules, profileJSON string) (res ApplyResult, err error) {
	return applyInputLocked(applyInput{shareLinks: shareLinks, rules: rules, profile: profileJSON})
}

// applyInput is one candidate: the texts, the secrets (nil = unchanged), and what subscription work belongs to it.
type applyInput struct {
	installDocument            func() error
	shareLinks, rules, profile string
	secrets                    map[string]string
	publishStrict              func()                // nil leaves the current matcher alone (including subscription refresh)
	refresh                    *subRefresh           // a refreshed subscription body to publish
	prefetched                 map[string]*subSource // first content of the subscriptions that are new to the core
}

func applyInputLocked(in applyInput) (res ApplyResult, err error) {
	defer dropParsedRuleSets()
	selectionTxn.Lock()
	defer selectionTxn.Unlock()
	if !running.Load() {
		for _, s := range in.prefetched {
			s.stop()
		}
		return res, errors.New("core is not running")
	}
	o := current
	if in.rules != current.Rules {
		o.geoMigrations = nil
	}
	o.ShareLinks, o.Rules, o.Profile = in.shareLinks, in.rules, in.profile
	if in.secrets != nil {
		o.SecretURLs = in.secrets
	}
	shareLinks := in.shareLinks
	prof, err := ParseProfile(in.profile)
	if err != nil {
		for _, s := range in.prefetched {
			s.stop()
		}
		return res, err
	}
	o = tailscaleOnlyOptions(o, prof)
	shareLinks = o.ShareLinks
	o, prof, err = migrateRawGEO(o, prof)
	if err != nil {
		for _, s := range in.prefetched {
			s.stop()
		}
		return res, err
	}
	var wantMixedPort int
	if prof != nil {
		wantMixedPort = prof.MixedPort
	}
	mixed, err := prepareMixedPort(wantMixedPort, o.ControllerPort)
	if err != nil {
		for _, s := range in.prefetched {
			s.stop()
		}
		return res, err
	}
	defer mixed.discard()

	plan, err := planSubscriptions(prof, o, in.refresh, in.prefetched)
	if err != nil {
		for _, s := range in.prefetched {
			s.stop()
		}
		return res, err
	}
	committed := false
	defer func() {
		if !committed { // nothing was published: the sources fetched for this candidate go away with it
			plan.discard()
			for _, s := range in.prefetched {
				s.stop()
			}
		}
	}()
	moves := plan.effectiveMoves()
	prof = profileWithMoves(prof, moves)
	local := parseLocalSources(prof, o.SecretURLs)
	ns, err := importNodes(shareLinks, prof, o.HomeDir, append(plan.subNodes(), localSubNodes(local)...), o.SecretURLs)
	if err != nil {
		return res, err
	}
	ns.localStates = localStatuses(local, ns.subDropped)

	// Providers: a live one is reused only when the whole definition is equal.
	reuse := map[string]*liveRuleSet{}
	for _, d := range ns.sets {
		if l := liveSets[d.Name]; l != nil && l.def == d {
			reuse[d.Name] = l
		}
	}
	if err := prepareRuleSets(ns.sets, reuse, o); err != nil {
		return res, err
	}

	candidate, err := prepareCandidate(o, ns, cur.Load(), reuse)
	if err != nil {
		return res, err
	}
	defer candidate.discard()
	info, next := candidate.info, candidate.next
	previous := candidate.previous
	stagedSelections := restoreNativeSelections(next.exits, previous, ns, selections.values, nil, moves)
	retired, vanished := map[string]bool{}, map[string]bool{}
	for name, old := range liveNodes {
		if candidate.nodes.nodes[name] != old {
			retired[name] = true
		}
		if next.exits[name] == nil {
			vanished[name] = true
		}
	}
	stale := connsThrough(retired)
	if applyFault != nil {
		if err := applyFault(); err != nil {
			return res, err
		}
	}
	if err := plan.writeCaches(); err != nil {
		return res, err
	}
	if applyBeforeSwap != nil {
		applyBeforeSwap()
	}
	poolReused := previous != nil && previous.names != nil && next.names != nil && previous.names.pool == next.names.pool
	var releaseQueries func()
	if !poolReused {
		releaseQueries = quiesceFakeQueries()
	}
	commitErr := selections.saveWithDocument(stagedSelections, in.installDocument)
	if commitErr == nil {
		publishWithChoices(func() {
			if in.publishStrict != nil {
				in.publishStrict()
			}
			publishNative(next)
			setIntranetUser(ns.intranet)
		})
	} else {
		if releaseQueries != nil {
			releaseQueries()
		}
		return res, commitErr
	}
	candidate.committed = true
	candidate.nodes.commit()
	mixed.commit()
	startNativeGroups(next.exits)
	if previous != nil {
		closeNativeGroups(previous.exits, next)
	}
	if !poolReused {
		persistFakePoolLocked()
		releaseQueries()
	}
	closeConns(stale)
	closeConns(connsThrough(vanished))
	newLive := map[string]*liveRuleSet{}
	for name, l := range liveSets {
		if reuse[name] != l {
			_ = l.provider.Close()
		}
	}
	for _, d := range ns.sets {
		newLive[d.Name] = &liveRuleSet{def: d, provider: next.sets[d.Name]}
	}
	nodesOrDNSChanged := len(retired) > 0 || len(vanished) > 0 ||
		!sameNodes(currentNode.nodes, ns.nodes) ||
		!reflect.DeepEqual(currentNode.groups, ns.groups) ||
		!reflect.DeepEqual(currentNode.chains, ns.chains) ||
		!reflect.DeepEqual(currentNode.tailscale, ns.tailscale) ||
		!reflect.DeepEqual(nonNil(currentNode.dnsDomains), nonNil(ns.dnsDomains))
	current, currentNode, lastMissing, liveSets = o, ns, info.MissingTargets, newLive
	subscriptionsDormant.Store(tailscaleOnly(prof))
	for _, set := range next.sets {
		set.Start()
	}
	setChainedLandings(ns.chains)
	setLiveMode(o.Rules)
	if ns.tailscale != nil {
		startTailscale(o.HomeDir)
	}
	applyTailscaleForwards(ns.tailscaleForwards)
	plan.commit(o.HomeDir, ns.subDropped)
	committed = true
	logV2Summary(applyStage(in), o.HomeDir, ns)
	if nodesOrDNSChanged {
		resetDoHResolvers() // a node of the same name may be another one now; strict DNS must not reuse its connection
	}
	res = ApplyResult{
		GEOMigrations:  append([]GEOMigration(nil), o.geoMigrations...),
		MissingTargets: append([]string(nil), info.MissingTargets...),
		GroupIssues:    ns.info.GroupIssues,
		Chains:         append([]ChainStatus(nil), ns.chains...),
		RuleSets:       ruleSetStatuses(newLive, ns.sets),
		Subscriptions:  subscriptionStatuses(),
		DNSAtNextStart: !reflect.DeepEqual(nonNil(appliedDNS), nonNil(ns.dnsDomains)),
	}
	return res, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
