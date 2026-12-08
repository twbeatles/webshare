package mutate

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"webshare-core/internal/permission"
)

// Concurrent deletes keep one metadata entry per trashed item and every
// item restores to its original sub-folder path (audit ISSUE-004).
func TestMoveToTrashConcurrentKeepsAllMetadata(t *testing.T) {
	// Canonicalize: ValidatePath always returns the EvalSymlinks (canonical)
	// form, and filepath.Rel is purely lexical, so Rel(rawRoot, canonicalPath)
	// yields ".."-laden garbage whenever t.TempDir() is not already canonical
	// (Windows CI: 8.3 short names like RUNNER~1, subst drives, letter case).
	// Production roots are normalized once in handlers.New; direct callers
	// must do the same (see permission.CanonicalRoot).
	root := permission.CanonicalRoot(t.TempDir())
	docs := filepath.Join(root, "docs")
	if err := os.MkdirAll(docs, 0o755); err != nil {
		t.Fatal(err)
	}
	const n = 20
	for i := 0; i < n; i++ {
		if err := os.WriteFile(filepath.Join(docs, "f"+itoa(i)+".txt"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := MoveToTrash(root, filepath.Join(docs, "f"+itoa(i)+".txt"), time.Now()); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("MoveToTrash: %v", err)
	}
	meta := LoadTrashMetadata(root)
	if len(meta.Entries) != n {
		t.Fatalf("metadata entries = %d, want %d", len(meta.Entries), n)
	}
	for name, entry := range meta.Entries {
		if entry.Pending {
			t.Fatalf("%s still pending", name)
		}
		ok, final := RestoreFromTrash(root, name)
		if !ok {
			t.Fatalf("restore %s: %s", name, final)
		}
		// Windows 8.3 짧은 경로(RUNNER~1)로 root와 final 표기가 달라질 수 있어 Rel 대신 끝 경로만 비교
		if filepath.Base(filepath.Dir(final)) != "docs" || !strings.HasPrefix(filepath.Base(final), "f") {
			t.Fatalf("restored to %s, want docs/f*.txt", final)
		}
	}
	if left := LoadTrashMetadata(root); len(left.Entries) != 0 {
		t.Fatalf("entries left after restore: %d", len(left.Entries))
	}
}

// Concurrent restores of different trash items with the same original name
// must diverge to name_N instead of overwriting each other (audit ISSUE-001).
func TestRestoreSameNameConcurrentDiverges(t *testing.T) {
	root := permission.CanonicalRoot(t.TempDir())
	victim := filepath.Join(root, "victim.txt")
	if err := os.WriteFile(victim, []byte("VERSION-ONE"), 0o644); err != nil {
		t.Fatal(err)
	}
	name1, err := MoveToTrash(root, victim, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(victim, []byte("VERSION-TWO"), 0o644); err != nil {
		t.Fatal(err)
	}
	name2, err := MoveToTrash(root, victim, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if name1 == name2 {
		t.Fatalf("trash names collide: %s", name1)
	}

	start := make(chan struct{})
	results := make([]struct {
		ok   bool
		path string
	}, 2)
	var wg sync.WaitGroup
	for i, name := range []string{name1, name2} {
		wg.Add(1)
		go func(slot int, trashName string) {
			defer wg.Done()
			<-start
			ok, final := RestoreFromTrash(root, trashName)
			results[slot].ok = ok
			results[slot].path = final
		}(i, name)
	}
	close(start)
	wg.Wait()
	for i, r := range results {
		if !r.ok {
			t.Fatalf("restore %d failed: %s", i, r.path)
		}
	}
	if results[0].path == results[1].path {
		t.Fatalf("both restores landed on %s; one version lost", results[0].path)
	}
	got := map[string]bool{}
	for _, r := range results {
		data, err := os.ReadFile(r.path)
		if err != nil {
			t.Fatal(err)
		}
		got[string(data)] = true
	}
	if !got["VERSION-ONE"] || !got["VERSION-TWO"] {
		t.Fatalf("versions lost, have %v", got)
	}
	if left := LoadTrashMetadata(root); len(left.Entries) != 0 {
		t.Fatalf("entries left after restore: %d", len(left.Entries))
	}
}

func TestExtractOriginalNameStripsUUID(t *testing.T) {
	cases := map[string]string{
		"20261022_230216_0277624c2d1c4be1b3ef49a2df11a424_report_v2.pdf": "report_v2.pdf",
		"20261022_230216_report.pdf":                                      "report.pdf",
		"plain.txt":                                                       "plain.txt",
	}
	for in, want := range cases {
		if got := ExtractOriginalName(in); got != want {
			t.Errorf("ExtractOriginalName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsoTimeHasFractionSeparator(t *testing.T) {
	got := isoTime(time.Date(2026, 10, 22, 23, 2, 16, 486171000, time.UTC))
	if got != "2026-10-22T23:02:16.486171" {
		t.Fatalf("isoTime = %q", got)
	}
	if got := isoTime(time.Date(2026, 10, 22, 23, 2, 16, 0, time.UTC)); got != "2026-10-22T23:02:16" {
		t.Fatalf("isoTime(zero us) = %q", got)
	}
}

// Items without metadata (lost entry or crash leftover) are re-registered;
// entries without an item are dropped.
func TestSelfHealTrashMetadata(t *testing.T) {
	root := permission.CanonicalRoot(t.TempDir())
	trashDir := filepath.Join(root, TrashDirName)
	if err := os.MkdirAll(trashDir, 0o755); err != nil {
		t.Fatal(err)
	}
	orphanItem := "20261022_230216_0277624c2d1c4be1b3ef49a2df11a424_a.txt"
	if err := os.WriteFile(filepath.Join(trashDir, orphanItem), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := updateTrashMetadata(root, func(meta *TrashMetadata) bool {
		meta.Entries["gone.txt"] = TrashEntry{TrashName: "gone.txt"}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if healed := SelfHealTrashMetadata(root, time.Now()); healed != 1 {
		t.Fatalf("healed = %d", healed)
	}
	meta := LoadTrashMetadata(root)
	if _, ok := meta.Entries["gone.txt"]; ok {
		t.Fatalf("orphan entry kept")
	}
	if e, ok := meta.Entries[orphanItem]; !ok || e.OriginalRelPath != "a.txt" || !e.Healed {
		t.Fatalf("healed entry = %+v", e)
	}
}

// A non-canonical root (symlink here, 8.3 short names / subst drives /
// letter case on Windows CI) must still trash and restore correctly once it
// is normalized with permission.CanonicalRoot. filepath.Rel is purely
// lexical, so Rel(rawRoot, ValidatePath-canonicalPath) yields ".."-laden
// garbage; this test reproduces that shape portably so Linux/macOS runs
// guard the Windows-only CI failure too.
func TestMoveRestoreWithSymlinkedRoot(t *testing.T) {
	backing := t.TempDir()
	linkRoot := filepath.Join(t.TempDir(), "linked-root")
	if err := os.Symlink(backing, linkRoot); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if resolved, _ := filepath.EvalSymlinks(linkRoot); resolved == linkRoot {
		t.Skipf("symlink did not produce a non-canonical path")
	}
	root := permission.CanonicalRoot(linkRoot)
	docs := filepath.Join(root, "docs")
	if err := os.MkdirAll(docs, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(docs, "f0.txt")
	if err := os.WriteFile(victim, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	name, err := MoveToTrash(root, victim, time.Now())
	if err != nil {
		t.Fatalf("MoveToTrash: %v", err)
	}
	ok, final := RestoreFromTrash(root, name)
	if !ok {
		t.Fatalf("restore: %s", final)
	}
	rel, err := filepath.Rel(root, final)
	if err != nil {
		t.Fatalf("Rel: %v", err)
	}
	if rel = filepath.ToSlash(rel); rel != "docs/f0.txt" {
		t.Fatalf("restored to %q, want docs/f0.txt", rel)
	}
}
