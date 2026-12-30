package main

import (
	"net/url"
	"strings"
	"testing"
)

func TestEpisodeFilters(t *testing.T) {
	for _, raw := range []string{"kind=rule", "status=new", "type=a-b", "detector=unknown",
		"from_us=-1", "until_us=0", "from_us=3&until_us=3", "from_us=9007199254740992",
		"until_us=x", "q=%00", "q=%ff", "q=" + strings.Repeat("я", 129)} {
		q, err := url.ParseQuery(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseFilter(q); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	q, _ := url.ParseQuery("kind=ml&detector=lightgbm&type=brute_force&status=confirmed&from_us=1&until_us=20")
	q.Set("q", " sensor'%_ ")
	f, err := parseFilter(q)
	if err != nil {
		t.Fatal(err)
	}
	sql, args := f.queryBefore(45)
	if len(args) != 7 || args[1] != "sensor'%_" || strings.Contains(sql, "sensor'%_") || args[6] != pageSize+1 {
		t.Errorf("unexpected query %s %v", sql, args)
	}
}

func TestFirstPageLimit(t *testing.T) {
	for _, filter := range []episodeFilter{{}, {kind: "threats"}, {kind: "ml"}, {detector: "both"}} {
		query, args := filter.queryBefore(900)
		if len(args) != 2 || args[0] != int64(900) || args[1] != pageSize+1 {
			t.Fatalf("%s %v", query, args)
		}
	}
}
