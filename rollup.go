package shortener

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"
)

// StatItem is a sorted count entry in analytics breakdowns.
type StatItem struct {
	Name  string `json:"name"`
	Value int    `json:"value"`
}

// StatsBreakdown holds sorted counts per analytics dimension.
type StatsBreakdown struct {
	Browser  []StatItem `json:"browser"`
	OS       []StatItem `json:"os"`
	Device   []StatItem `json:"device"`
	Country  []StatItem `json:"country"`
	Referrer []StatItem `json:"referrer"`
	Source   []StatItem `json:"source"`
}

// PeriodStats summarizes visits over a time window with per-interval views.
type PeriodStats struct {
	Stats StatsBreakdown `json:"stats"`
	Views []int          `json:"views"`
	Total int            `json:"total"`
}

// StatsResponse holds standard 24h / 7d / 30d / 12m shortlink analytics rollups.
type StatsResponse struct {
	LastDay   PeriodStats `json:"lastDay"`
	LastWeek  PeriodStats `json:"lastWeek"`
	LastMonth PeriodStats `json:"lastMonth"`
	LastYear  PeriodStats `json:"lastYear"`
	UpdatedAt time.Time   `json:"updatedAt"`
}

// HourlyBucket is a JSON-serializable hourly rollup row for a single shortlink.
type HourlyBucket struct {
	LinkID    string         `json:"linkId"`
	Hour      time.Time      `json:"hour"`
	Total     int            `json:"total"`
	Browsers  map[string]int `json:"browsers"`
	OS        map[string]int `json:"os"`
	Devices   map[string]int `json:"devices"`
	Countries map[string]int `json:"countries"`
	Referrers map[string]int `json:"referrers"`
	Sources   map[string]int `json:"sources"`
	UpdatedAt time.Time      `json:"updatedAt"`
}

// TruncateHour normalizes t to the start of its UTC hour.
func TruncateHour(t time.Time) time.Time {
	if t.IsZero() {
		t = time.Now().UTC()
	}
	return t.UTC().Truncate(time.Hour)
}

// FormatTruncatedHour formats t as "YYYY-MM-DD HH:00:00" in UTC for SQL grouping.
func FormatTruncatedHour(t time.Time) string {
	return TruncateHour(t).Format("2006-01-02 15:04:05")
}

// MarshalCountMap encodes a dimension count map to compact JSON.
func MarshalCountMap(m map[string]int) ([]byte, error) {
	if m == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(m)
}

// UnmarshalCountMap decodes a JSON object into a map[string]int (returning an
// empty map for blank input).
func UnmarshalCountMap(raw []byte) (map[string]int, error) {
	out := make(map[string]int)
	if len(strings.TrimSpace(string(raw))) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// RollupAggregator is a thread-safe in-memory hourly JSON rollup store that
// implements VisitSink and computes LastDay/LastWeek/LastMonth/LastYear rollups.
type RollupAggregator struct {
	mu      sync.RWMutex
	buckets map[string]map[time.Time]*HourlyBucket // linkID -> hour -> bucket
}

// NewRollupAggregator creates an empty hourly rollup aggregator.
func NewRollupAggregator() *RollupAggregator {
	return &RollupAggregator{
		buckets: make(map[string]map[time.Time]*HourlyBucket),
	}
}

// RecordVisit folds a ParsedVisit into its link's UTC hourly bucket.
func (a *RollupAggregator) RecordVisit(_ context.Context, v ParsedVisit) error {
	ts := v.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
	}
	hour := TruncateHour(ts)

	browser := normalizeDim(v.Browser, "other")
	osName := normalizeDim(v.OS, "other")
	device := normalizeDim(v.Device, "other")
	country := normalizeDim(v.Country, "unknown")
	referrer := normalizeDim(v.Referrer, "direct")
	source := normalizeDim(v.Source, "direct")

	a.mu.Lock()
	defer a.mu.Unlock()

	linkBuckets, ok := a.buckets[v.LinkID]
	if !ok {
		linkBuckets = make(map[time.Time]*HourlyBucket)
		a.buckets[v.LinkID] = linkBuckets
	}
	b, ok := linkBuckets[hour]
	if !ok {
		b = &HourlyBucket{
			LinkID:    v.LinkID,
			Hour:      hour,
			Browsers:  make(map[string]int),
			OS:        make(map[string]int),
			Devices:   make(map[string]int),
			Countries: make(map[string]int),
			Referrers: make(map[string]int),
			Sources:   make(map[string]int),
		}
		linkBuckets[hour] = b
	}
	b.Total++
	b.Browsers[browser]++
	b.OS[osName]++
	b.Devices[device]++
	b.Countries[country]++
	b.Referrers[referrer]++
	b.Sources[source]++
	b.UpdatedAt = ts
	return nil
}

// Buckets returns a deep copy of all hourly buckets recorded for linkID, sorted
// chronologically by Hour ascending.
func (a *RollupAggregator) Buckets(linkID string) []HourlyBucket {
	a.mu.RLock()
	defer a.mu.RUnlock()

	linkBuckets := a.buckets[linkID]
	out := make([]HourlyBucket, 0, len(linkBuckets))
	for _, b := range linkBuckets {
		out = append(out, cloneBucket(b))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hour.Before(out[j].Hour) })
	return out
}

// Stats computes 24h/7d/30d/12m analytics for linkID as of now.
func (a *RollupAggregator) Stats(linkID string, now time.Time) StatsResponse {
	return AggregateBuckets(a.Buckets(linkID), now)
}

// MarshalJSON exports all hourly buckets grouped by linkID as JSON.
func (a *RollupAggregator) MarshalJSON() ([]byte, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	snapshot := make(map[string][]HourlyBucket, len(a.buckets))
	for linkID, byHour := range a.buckets {
		list := make([]HourlyBucket, 0, len(byHour))
		for _, b := range byHour {
			list = append(list, cloneBucket(b))
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Hour.Before(list[j].Hour) })
		snapshot[linkID] = list
	}
	return json.Marshal(snapshot)
}

// AggregateBuckets rolls up arbitrary HourlyBucket slices (whether from
// RollupAggregator or SQL database rows) into LastDay, LastWeek, LastMonth, and
// LastYear period breakdowns.
func AggregateBuckets(buckets []HourlyBucket, now time.Time) StatsResponse {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	dayStats := newRawPeriod(24)
	weekStats := newRawPeriod(7)
	monthStats := newRawPeriod(30)
	yearStats := newRawPeriod(12)

	type periodSpec struct {
		rs   *rawPeriod
		from time.Time
		diff func(time.Time, time.Time) int
	}

	periods := []periodSpec{
		{
			rs:   dayStats,
			from: now.Add(-24 * time.Hour),
			diff: func(n, c time.Time) int { return int(n.Sub(c) / time.Hour) },
		},
		{
			rs:   weekStats,
			from: now.AddDate(0, 0, -7),
			diff: func(n, c time.Time) int { return int(n.Sub(c) / (24 * time.Hour)) },
		},
		{
			rs:   monthStats,
			from: now.AddDate(0, 0, -30),
			diff: func(n, c time.Time) int { return int(n.Sub(c) / (24 * time.Hour)) },
		},
		{
			rs:   yearStats,
			from: now.AddDate(0, -12, 0),
			diff: differenceInMonths,
		},
	}

	for _, b := range buckets {
		if b.Hour.IsZero() || b.Total <= 0 {
			continue
		}
		created := b.Hour.UTC()
		for _, p := range periods {
			if !created.After(p.from) {
				continue
			}
			d := p.diff(now, created)
			idx := len(p.rs.views) - d - 1
			if idx < 0 {
				idx = 0
			} else if idx >= len(p.rs.views) {
				idx = len(p.rs.views) - 1
			}
			mergeCounts(p.rs.browser, b.Browsers)
			mergeCounts(p.rs.os, b.OS)
			mergeCounts(p.rs.device, b.Devices)
			mergeCounts(p.rs.country, b.Countries)
			mergeCounts(p.rs.referrer, b.Referrers)
			mergeCounts(p.rs.source, b.Sources)
			p.rs.views[idx] += b.Total
			p.rs.total += b.Total
		}
	}

	return StatsResponse{
		LastDay:   dayStats.toPeriodStats(),
		LastWeek:  weekStats.toPeriodStats(),
		LastMonth: monthStats.toPeriodStats(),
		LastYear:  yearStats.toPeriodStats(),
		UpdatedAt: now,
	}
}

type rawPeriod struct {
	browser  map[string]int
	os       map[string]int
	device   map[string]int
	country  map[string]int
	referrer map[string]int
	source   map[string]int
	views    []int
	total    int
}

func newRawPeriod(buckets int) *rawPeriod {
	return &rawPeriod{
		browser: map[string]int{
			"chrome": 0, "edge": 0, "firefox": 0, "ie": 0, "opera": 0, "other": 0, "safari": 0,
		},
		os: map[string]int{
			"android": 0, "ios": 0, "linux": 0, "macos": 0, "other": 0, "windows": 0,
		},
		device: map[string]int{
			"desktop": 0, "mobile": 0, "tablet": 0, "other": 0,
		},
		country:  make(map[string]int),
		referrer: make(map[string]int),
		source:   make(map[string]int),
		views:    make([]int, buckets),
	}
}

func (rp *rawPeriod) toPeriodStats() PeriodStats {
	return PeriodStats{
		Stats: StatsBreakdown{
			Browser:  mapToSortedItems(rp.browser),
			OS:       mapToSortedItems(rp.os),
			Device:   mapToSortedItems(rp.device),
			Country:  mapToSortedItems(rp.country),
			Referrer: mapToSortedItems(rp.referrer),
			Source:   mapToSortedItems(rp.source),
		},
		Views: rp.views,
		Total: rp.total,
	}
}

func mapToSortedItems(m map[string]int) []StatItem {
	items := make([]StatItem, 0, len(m))
	for k, v := range m {
		items = append(items, StatItem{Name: k, Value: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Value != items[j].Value {
			return items[i].Value > items[j].Value
		}
		return items[i].Name < items[j].Name
	})
	return items
}

func mergeCounts(dst, src map[string]int) {
	for k, v := range src {
		dst[k] += v
	}
}

func normalizeDim(v, fallback string) string {
	s := strings.ToLower(strings.TrimSpace(v))
	if s == "" {
		return fallback
	}
	return s
}

func cloneBucket(b *HourlyBucket) HourlyBucket {
	return HourlyBucket{
		LinkID:    b.LinkID,
		Hour:      b.Hour,
		Total:     b.Total,
		Browsers:  copyMap(b.Browsers),
		OS:        copyMap(b.OS),
		Devices:   copyMap(b.Devices),
		Countries: copyMap(b.Countries),
		Referrers: copyMap(b.Referrers),
		Sources:   copyMap(b.Sources),
		UpdatedAt: b.UpdatedAt,
	}
}

func copyMap(m map[string]int) map[string]int {
	out := make(map[string]int, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func differenceInMonths(later, earlier time.Time) int {
	later = later.UTC()
	earlier = earlier.UTC()
	months := (later.Year()-earlier.Year())*12 + int(later.Month()-earlier.Month())
	if later.Day() < earlier.Day() {
		nextDay := later.AddDate(0, 0, 1)
		if nextDay.Month() == later.Month() {
			months--
		}
	}
	if months < 0 {
		return 0
	}
	return months
}
