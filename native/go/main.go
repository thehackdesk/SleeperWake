// Command sleeperwake-go is a concurrent ledger auditor for SleeperWake.
//
// It verifies a sealed memory ledger (JSONL, or JSON array /
// {"memories": [...]}) against the same hash chain the Python engine
// produces:
//
//	hash = sha256(canonical(entry))
//	canonical = {"id":...,"prev":...,"source":...,"text":...,"ts":...}
//
// Canonical form is byte-compatible with Python's
// json.dumps(core, sort_keys=True, ensure_ascii=False, separators=(",", ":")):
// keys sorted, no spaces, non-ASCII written as raw UTF-8, and only the
// escapes Python emits. encoding/json is deliberately not used for the
// canonical bytes, because it escapes <, > and & by default and Python
// does not — that would silently change every hash containing them.
//
// Hash recomputation is fanned out over a worker pool; chain linkage is
// then checked sequentially so the first failure reported is deterministic
// and matches the Python verifier (insert / delete / reorder shows up as
// a chain break, edited content as a hash mismatch).
//
// Usage:
//
//	sleeperwake-go [verify] <ledger.jsonl> [--json] [--workers N]
//
// Exit codes: 0 = ledger intact, 2 = tampered / chain break,
// 1 = usage, I/O or parse error. Memory content is treated as data and
// is never executed. Standard library only.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const version = "1.0.0"

// genesis is the prev pointer of the first entry: 64 zero hex digits,
// matching GENESIS in sleeperwake.py.
const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is one normalized ledger memory. Only ID, TS, Source, Text and
// Prev enter the hash; Hash is the stored value being checked.
type Entry struct {
	ID     string
	TS     string
	Source string
	Text   string
	Prev   string
	Hash   string
}

// flexibleString accepts a JSON string, number or boolean, mirroring the
// Python loader's str(...) coercion for ids and timestamps.
type flexibleString string

func (f *flexibleString) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "null" {
		*f = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*f = flexibleString(s)
		return nil
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return fmt.Errorf("expected a scalar value, got %s", trimmed)
	}
	// Number or boolean literal: keep its textual form, as str() would
	// for the common cases (e.g. a numeric id 123 -> "123").
	*f = flexibleString(trimmed)
	return nil
}

// rawEntry mirrors the field aliases the Python normalize() accepts.
type rawEntry struct {
	ID        flexibleString `json:"id"`
	TS        flexibleString `json:"ts"`
	Timestamp flexibleString `json:"timestamp"`
	Date      flexibleString `json:"date"`
	Source    flexibleString `json:"source"`
	Text      flexibleString `json:"text"`
	Content   flexibleString `json:"content"`
	Memory    flexibleString `json:"memory"`
	Prev      flexibleString `json:"prev"`
	Hash      flexibleString `json:"hash"`
}

func firstNonEmpty(values ...flexibleString) string {
	for _, v := range values {
		if v != "" {
			return string(v)
		}
	}
	return ""
}

// normalize applies the same defaults as sleeperwake.py: fallback id
// mNNNN (1-based position), source lower-cased, "unknown" when absent.
func normalize(raw rawEntry, position int) Entry {
	id := string(raw.ID)
	if id == "" {
		id = fmt.Sprintf("m%04d", position)
	}
	source := strings.ToLower(firstNonEmpty(raw.Source, "unknown"))
	return Entry{
		ID:     id,
		TS:     firstNonEmpty(raw.TS, raw.Timestamp, raw.Date),
		Source: source,
		Text:   firstNonEmpty(raw.Text, raw.Content, raw.Memory),
		Prev:   string(raw.Prev),
		Hash:   string(raw.Hash),
	}
}

// writeJSONString writes s exactly as Python's json encoder does with
// ensure_ascii=False: quote, backslash and the short escapes \b \f \n
// \r \t, other control characters as \u00xx, everything else raw UTF-8.
func writeJSONString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// canonical returns the byte-exact string the Python engine hashes:
// the five core fields, keys sorted (id, prev, source, text, ts),
// compact separators.
func canonical(e Entry) string {
	var b strings.Builder
	b.Grow(len(e.ID) + len(e.Prev) + len(e.Source) + len(e.Text) + len(e.TS) + 48)
	b.WriteString(`{"id":`)
	writeJSONString(&b, e.ID)
	b.WriteString(`,"prev":`)
	writeJSONString(&b, e.Prev)
	b.WriteString(`,"source":`)
	writeJSONString(&b, e.Source)
	b.WriteString(`,"text":`)
	writeJSONString(&b, e.Text)
	b.WriteString(`,"ts":`)
	writeJSONString(&b, e.TS)
	b.WriteByte('}')
	return b.String()
}

// entryHash is sha256 of the canonical form, lower-case hex.
func entryHash(e Entry) string {
	sum := sha256.Sum256([]byte(canonical(e)))
	return hex.EncodeToString(sum[:])
}

// loadLedger reads a sealed ledger. .json files may hold an array or an
// object with a "memories" array; anything else is read as JSONL (one
// object per line, blank lines skipped).
func loadLedger(path string) ([]Entry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(filepath.Ext(path), ".json") {
		return parseJSON(data)
	}
	return parseJSONL(data)
}

func parseJSON(data []byte) ([]Entry, error) {
	var list []rawEntry
	if err := json.Unmarshal(data, &list); err != nil {
		var wrapped struct {
			Memories []rawEntry `json:"memories"`
		}
		if wrapErr := json.Unmarshal(data, &wrapped); wrapErr != nil {
			return nil, fmt.Errorf("parse JSON ledger: %w", err)
		}
		list = wrapped.Memories
	}
	entries := make([]Entry, 0, len(list))
	for i, raw := range list {
		entries = append(entries, normalize(raw, i+1))
	}
	return entries, nil
}

func parseJSONL(data []byte) ([]Entry, error) {
	var entries []Entry
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	// Memories can be long; allow lines up to 16 MiB.
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var raw rawEntry
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			return nil, fmt.Errorf("line %d: parse ledger entry: %w", lineNo, err)
		}
		// Position is the line number, as in the Python loader, so
		// fallback ids agree even when blank lines are present.
		entries = append(entries, normalize(raw, lineNo))
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read ledger: %w", err)
	}
	return entries, nil
}

// Report is the audit result, printed as text or JSON.
type Report struct {
	OK            bool    `json:"ok"`
	Entries       int     `json:"entries"`
	Head          string  `json:"head"`
	Workers       int     `json:"workers"`
	HashesChecked int     `json:"hashes_checked"`
	FirstBadID    string  `json:"first_bad_id,omitempty"`
	FirstBadIndex int     `json:"first_bad_index,omitempty"` // 1-based
	Reason        string  `json:"reason,omitempty"`
	Message       string  `json:"message"`
	ElapsedMS     float64 `json:"elapsed_ms"`
}

// verify recomputes every entry hash concurrently, then walks the chain
// in order and reports the first break or mismatch, exactly as the
// sequential Python verifier would.
func verify(entries []Entry, workers int) Report {
	start := time.Now()
	if workers < 1 {
		workers = runtime.NumCPU()
	}
	if workers > 256 {
		workers = 256
	}
	if len(entries) > 0 && workers > len(entries) {
		workers = len(entries)
	}

	hashes := make([]string, len(entries))
	if len(entries) > 0 {
		jobs := make(chan int)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range jobs {
					// Each worker writes only its own indices.
					hashes[i] = entryHash(entries[i])
				}
			}()
		}
		for i := range entries {
			jobs <- i
		}
		close(jobs)
		wg.Wait()
	}

	report := Report{
		OK:            true,
		Entries:       len(entries),
		Head:          genesis,
		Workers:       workers,
		HashesChecked: len(entries),
	}
	prev := genesis
	for i, e := range entries {
		if e.Prev != prev {
			report.OK = false
			report.FirstBadID = e.ID
			report.FirstBadIndex = i + 1
			report.Reason = "chain-break"
			report.Message = fmt.Sprintf("chain break at %s: prev does not match previous hash (insert/delete/reorder?)", e.ID)
			break
		}
		if e.Hash != hashes[i] {
			report.OK = false
			report.FirstBadID = e.ID
			report.FirstBadIndex = i + 1
			report.Reason = "hash-mismatch"
			report.Message = fmt.Sprintf("tampered memory %s: content hash mismatch", e.ID)
			break
		}
		prev = e.Hash
	}
	report.Head = prev
	if report.OK {
		report.Message = fmt.Sprintf("ledger intact: %d memories, head %s…", len(entries), prev[:12])
	}
	report.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
	return report
}

const usage = `SleeperWake Go ledger auditor ` + version + `

Usage:
  sleeperwake-go [verify] <ledger.jsonl> [--json] [--workers N]

Verifies the sha256 hash chain of a sealed SleeperWake ledger,
byte-compatible with the Python engine. Hashes are recomputed
concurrently; the first chain break or tampered entry is reported.

Exit codes: 0 intact, 2 tampered / chain break, 1 usage or I/O error.
`

func run(args []string) int {
	if len(args) > 0 && args[0] == "verify" {
		args = args[1:]
	}

	jsonOut := false
	workers := 0
	var files []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			fmt.Print(usage)
			return 0
		case arg == "--version":
			fmt.Println("SleeperWake Go ledger auditor " + version)
			return 0
		case arg == "--json":
			jsonOut = true
		case arg == "--workers":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "error: --workers needs a value")
				return 1
			}
			i++
			n, err := strconv.Atoi(args[i])
			if err != nil || n < 1 {
				fmt.Fprintf(os.Stderr, "error: --workers must be a positive integer, got %q\n", args[i])
				return 1
			}
			workers = n
		case strings.HasPrefix(arg, "--workers="):
			n, err := strconv.Atoi(strings.TrimPrefix(arg, "--workers="))
			if err != nil || n < 1 {
				fmt.Fprintf(os.Stderr, "error: --workers must be a positive integer, got %q\n", arg)
				return 1
			}
			workers = n
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintf(os.Stderr, "error: unknown flag %q\n\n%s", arg, usage)
			return 1
		default:
			files = append(files, arg)
		}
	}
	if len(files) != 1 {
		fmt.Fprintf(os.Stderr, "error: expected exactly one ledger file\n\n%s", usage)
		return 1
	}

	entries, err := loadLedger(files[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	report := verify(entries, workers)
	if jsonOut {
		encoded, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: encode report: %v\n", err)
			return 1
		}
		fmt.Println(string(encoded))
	} else {
		icon := "✅"
		if !report.OK {
			icon = "🛑"
		}
		fmt.Printf("%s %s\n", icon, report.Message)
		fmt.Printf("entries=%d workers=%d hashes_checked=%d elapsed=%.2fms head=%s\n",
			report.Entries, report.Workers, report.HashesChecked, report.ElapsedMS, report.Head)
	}
	if !report.OK {
		return 2
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:]))
}
