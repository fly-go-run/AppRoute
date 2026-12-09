package engine

import (
	"reflect"
	"testing"
)

// NF1: an older profile's service groups gain every node (the match-all filter, which the app adds on migration) without
// losing a member or changing the choice; its region groups are untouched.
func TestMatchAllFilterOnAServiceGroupIsAdditive(t *testing.T) {
	nodes := []string{"HK 01", "Tokyo 01", "Home"}
	region := ProfileGroup{Name: "香港节点", Type: groupTypeURLTest, Filter: "HK", Interval: 600, Tolerance: 100}
	legacy := ProfileGroup{Name: "流媒体", Type: groupTypeSelect, Members: []string{SelectGroup, "香港节点"}, Initial: SelectGroup}
	migrated := legacy
	migrated.Members = []string{SelectGroup, "香港节点", AutoGroup, "DIRECT"}
	migrated.Filter = ".*"

	before, _ := expandGroups(&Profile{Groups: []ProfileGroup{legacy, region}}, nodes, nil, nil, nil)
	after, issues := expandGroups(&Profile{Groups: []ProfileGroup{migrated, region}}, nodes, nil, nil, nil)
	if len(issues) != 0 {
		t.Fatalf("issues = %v", issues)
	}
	byName := func(gs []renderedGroup, name string) renderedGroup {
		for _, g := range gs {
			if g.name == name {
				return g
			}
		}
		t.Fatalf("no group %s", name)
		return renderedGroup{}
	}
	was, now := byName(before, "流媒体"), byName(after, "流媒体")
	if !reflect.DeepEqual(now.members[:len(was.members)], was.members) {
		t.Errorf("members %v do not start with the old %v", now.members, was.members)
	}
	if want := []string{SelectGroup, "香港节点", AutoGroup, "DIRECT", "HK 01", "Tokyo 01", "Home"}; !reflect.DeepEqual(now.members, want) {
		t.Errorf("members = %v, want %v", now.members, want)
	}
	if now.initial != was.initial {
		t.Errorf("initial %q -> %q", was.initial, now.initial)
	}
	if !reflect.DeepEqual(byName(before, "香港节点").members, byName(after, "香港节点").members) {
		t.Error("a region group changed")
	}
}
