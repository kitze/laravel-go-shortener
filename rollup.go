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
// empty mutable map for blank or JSON null input).
func UnmarshalCountMap(raw []byte) (map[string]int, error) {
	out := make(map[string]int)
	if len(strings.TrimSpace(string(raw))) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = make(map[string]int)
	}
	return out, nil
}

// DefaultRollupRetention is the default historical bucket retention window for
// [RollupAggregator], covering the full 12-month reporting horizon with margin.
const DefaultRollupRetention = 370 * 24 * time.Hour

// RollupAggregator is a thread-safe in-memory hourly JSON rollup store that
// implements VisitSink and computes LastDay/LastWeek/LastMonth/LastYear rollups.
type RollupAggregator struct {
	mu             sync.RWMutex
	buckets        map[string]map[time.Time]*HourlyBucket // linkID -> hour -> bucket
	retention      time.Duration
	latestHour     time.Time
	lastPrunedHour time.Time
}

// NewRollupAggregator creates an empty hourly rollup aggregator with
// [DefaultRollupRetention].
func NewRollupAggregator() *RollupAggregator {
	return NewRollupAggregatorWithRetention(DefaultRollupRetention)
}

// NewRollupAggregatorWithRetention creates an hourly rollup aggregator that
// automatically prunes buckets older than retention (<= 0 disables automatic
// pruning; explicit [RollupAggregator.PruneBefore] remains available).
func NewRollupAggregatorWithRetention(retention time.Duration) *RollupAggregator {
	return &RollupAggregator{
		buckets:   make(map[string]map[time.Time]*HourlyBucket),
		retention: retention,
	}
}

// SetRetention updates the automatic retention duration (<= 0 disables automatic
// pruning).
func (a *RollupAggregator) SetRetention(retention time.Duration) {
	a.mu.Lock()
	a.retention = retention
	a.lastPrunedHour = time.Time{}
	a.mu.Unlock()
}

// PruneBefore removes all hourly buckets strictly before cutoff (UTC) and
// deletes empty link entries, returning the number of removed buckets.
func (a *RollupAggregator) PruneBefore(cutoff time.Time) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pruneBeforeLocked(cutoff.UTC())
}

func (a *RollupAggregator) pruneBeforeLocked(cutoff time.Time) int {
	removed := 0
	for linkID, byHour := range a.buckets {
		for h := range byHour {
			if h.Before(cutoff) {
				delete(byHour, h)
				removed++
			}
		}
		if len(byHour) == 0 {
			delete(a.buckets, linkID)
		}
	}
	return removed
}

// RecordVisit folds a ParsedVisit into its link's UTC hourly bucket.
func (a *RollupAggregator) RecordVisit(ctx context.Context, v ParsedVisit) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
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

	if hour.After(a.latestHour) {
		a.latestHour = hour
	}
	if a.retention > 0 {
		cutoff := a.latestHour.Add(-a.retention)
		if hour.Before(cutoff) {
			return nil
		}
		if a.lastPrunedHour.Before(a.latestHour) {
			a.pruneBeforeLocked(cutoff)
			a.lastPrunedHour = a.latestHour
		}
	}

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
	if ts.After(b.UpdatedAt) {
		b.UpdatedAt = ts
	}
	return nil
}

// Buckets returns a deep copy of all hourly buckets recorded for linkID, sorted
// chronologically by Hour ascending.
func (a *RollupAggregator) Buckets(linkID string) []HourlyBucket {
	a.mu.RLock()
	linkBuckets := a.buckets[linkID]
	out := make([]HourlyBucket, 0, len(linkBuckets))
	for _, b := range linkBuckets {
		out = append(out, cloneBucket(b))
	}
	a.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool { return out[i].Hour.Before(out[j].Hour) })
	return out
}

// Stats computes UTC-aligned 24h/7d/30d/12m analytics for linkID as of now.
func (a *RollupAggregator) Stats(linkID string, now time.Time) StatsResponse {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	yearStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -11, 0)

	a.mu.RLock()
	linkBuckets := a.buckets[linkID]
	relevant := make([]HourlyBucket, 0, len(linkBuckets))
	for _, b := range linkBuckets {
		h := b.Hour.UTC()
		if h.Before(yearStart) || h.After(now) {
			continue
		}
		relevant = append(relevant, cloneBucket(b))
	}
	a.mu.RUnlock()

	return AggregateBuckets(relevant, now)
}

// MarshalJSON exports all hourly buckets grouped by linkID as JSON.
func (a *RollupAggregator) MarshalJSON() ([]byte, error) {
	a.mu.RLock()
	snapshot := make(map[string][]HourlyBucket, len(a.buckets))
	for linkID, byHour := range a.buckets {
		list := make([]HourlyBucket, 0, len(byHour))
		for _, b := range byHour {
			list = append(list, cloneBucket(b))
		}
		snapshot[linkID] = list
	}
	a.mu.RUnlock()

	for _, list := range snapshot {
		sort.Slice(list, func(i, j int) bool { return list[i].Hour.Before(list[j].Hour) })
	}
	return json.Marshal(snapshot)
}

// AggregateBuckets rolls up arbitrary HourlyBucket slices (whether from
// RollupAggregator or SQL database rows) into UTC-aligned LastDay (24 UTC
// hours), LastWeek (7 UTC calendar days), LastMonth (30 UTC calendar days),
// and LastYear (12 UTC calendar months) period breakdowns ending at now.
// Buckets with Hour strictly after now are excluded.
func AggregateBuckets(buckets []HourlyBucket, now time.Time) StatsResponse {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	currentHour := now.Truncate(time.Hour)
	currentDay := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	currentMonth := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)

	dayStart := currentHour.Add(-23 * time.Hour)
	weekStart := currentDay.AddDate(0, 0, -6)
	monthStart := currentDay.AddDate(0, 0, -29)
	yearStart := currentMonth.AddDate(0, -11, 0)

	dayStats := newRawPeriod(24)
	weekStats := newRawPeriod(7)
	monthStats := newRawPeriod(30)
	yearStats := newRawPeriod(12)

	addToPeriod := func(rp *rawPeriod, idx int, b HourlyBucket) {
		if idx < 0 || idx >= len(rp.views) {
			return
		}
		mergeCounts(rp.browser, b.Browsers)
		mergeCounts(rp.os, b.OS)
		mergeCounts(rp.device, b.Devices)
		mergeCounts(rp.country, b.Countries)
		mergeCounts(rp.referrer, b.Referrers)
		mergeCounts(rp.source, b.Sources)
		rp.views[idx] += b.Total
		rp.total += b.Total
	}

	for _, b := range buckets {
		if b.Hour.IsZero() || b.Total <= 0 {
			continue
		}
		created := b.Hour.UTC()
		if created.After(now) {
			continue
		}

		createdHour := created.Truncate(time.Hour)
		if !createdHour.Before(dayStart) && !createdHour.After(currentHour) {
			d := int(currentHour.Sub(createdHour) / time.Hour)
			addToPeriod(dayStats, len(dayStats.views)-1-d, b)
		}

		createdDay := time.Date(created.Year(), created.Month(), created.Day(), 0, 0, 0, 0, time.UTC)
		if !createdDay.Before(weekStart) && !createdDay.After(currentDay) {
			d := int(currentDay.Sub(createdDay) / (24 * time.Hour))
			addToPeriod(weekStats, len(weekStats.views)-1-d, b)
		}
		if !createdDay.Before(monthStart) && !createdDay.After(currentDay) {
			d := int(currentDay.Sub(createdDay) / (24 * time.Hour))
			addToPeriod(monthStats, len(monthStats.views)-1-d, b)
		}

		createdMonth := time.Date(created.Year(), created.Month(), 1, 0, 0, 0, 0, time.UTC)
		if !createdMonth.Before(yearStart) && !createdMonth.After(currentMonth) {
			d := (currentMonth.Year()-createdMonth.Year())*12 + int(currentMonth.Month()-createdMonth.Month())
			addToPeriod(yearStats, len(yearStats.views)-1-d, b)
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
