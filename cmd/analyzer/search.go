package main

import (
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

type episodeFilter struct {
	kind, query, eventType, detector, status string
	from, until                              int64
}

var ipv4Query = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`)
var typeID = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

func parseFilter(values url.Values) (episodeFilter, error) {
	f := episodeFilter{kind: values.Get("kind"), query: strings.TrimSpace(values.Get("q")),
		eventType: values.Get("type"), detector: values.Get("detector"), status: values.Get("status")}
	invalid := errors.New("invalid episode filter")
	if !slices.Contains([]string{"", "threats", "ml"}, f.kind) ||
		!slices.Contains([]string{"", "unreviewed", "confirmed", "false_positive"}, f.status) ||
		!slices.Contains([]string{"", "rule", "both", "lightgbm", "isolation_forest"}, f.detector) ||
		(f.eventType != "" && !typeID.MatchString(f.eventType)) ||
		!utf8.ValidString(f.query) || utf8.RuneCountInString(f.query) > 128 || strings.ContainsRune(f.query, 0) {
		return f, invalid
	}
	for name, field := range map[string]*int64{"from_us": &f.from, "until_us": &f.until} {
		if raw := values.Get(name); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n < 0 || n > 9007199254740991 || (name == "until_us" && n == 0) {
				return f, invalid
			}
			*field = n
		}
	}
	if f.until != 0 && f.from >= f.until {
		return f, invalid
	}
	return f, nil
}

const isolationTrigger = `COALESCE(payload->'assessments'->'isolation_forest'->'triggered'='true'::jsonb,false)`
const lightTrigger = `COALESCE(payload->'assessments'->'lightgbm'->'triggered'='true'::jsonb,false)`
const modelSignal = "(" + isolationTrigger + " OR " + lightTrigger + ")"
const mlOnly = `(payload->>'rule'='' AND ` + modelSignal + ")"
const eventTypeExpr = `COALESCE(NULLIF(payload->>'rule',''),CASE WHEN ` + lightTrigger + ` THEN NULLIF(payload#>>'{assessments,lightgbm,predicted_class}','') END,'anomaly')`

// Only fixed SQL fragments are appended. Values, including literal search text, are bound.
func (f episodeFilter) queryBefore(cursor int64) (string, []any) {
	where := "change_id < $1"
	args := []any{cursor}
	bind := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	switch f.kind {
	case "threats":
		where += " AND payload->>'rule'<>''"
	case "ml":
		where += " AND " + mlOnly
	}
	switch f.detector {
	case "rule":
		where += " AND payload->>'rule'<>'' AND NOT " + modelSignal
	case "both":
		where += " AND payload->>'rule'<>'' AND " + modelSignal
	case "isolation_forest":
		where += " AND " + isolationTrigger
	case "lightgbm":
		where += " AND " + lightTrigger
	}
	if ipv4Query.MatchString(f.query) {
		where += " AND " + bind(f.query) + " IN (payload->>'src_ip',payload->>'dst_ip')"
	} else if f.query != "" {
		where += ` AND strpos(lower(concat_ws(' ',payload->>'src_ip',payload->>'dst_ip',payload->>'sensor_id',
            payload->>'run_id',payload->>'episode_id',` + eventTypeExpr + `)),lower(` + bind(f.query) + `))>0`
	}
	if f.eventType != "" {
		where += " AND " + eventTypeExpr + "=" + bind(f.eventType)
	}
	if f.status != "" {
		where += " AND payload->>'review_status'=" + bind(f.status)
	}
	if f.from > 0 {
		where += " AND (payload->>'detected_at_us')::bigint >= " + bind(f.from)
	}
	if f.until > 0 {
		where += " AND (payload->>'detected_at_us')::bigint < " + bind(f.until)
	}
	limit := bind(pageSize + 1)
	return "SELECT change_id,payload FROM episodes WHERE " + where + " ORDER BY change_id DESC LIMIT " + limit, args
}
