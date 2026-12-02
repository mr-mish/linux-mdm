package kvfile

import "testing"

func TestSetIsIdempotentAndCommentsOutOverrides(t *testing.T) {
	in := "# comment\nPASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nUMASK 022\n"
	pairs := []Pair{{"PASS_MAX_DAYS", "90"}, {"PASS_MIN_DAYS", "1"}}
	got := Set(in, Space, pairs)
	want := "# comment\n# PASS_MAX_DAYS\t99999  # overridden by linux-mdm\n# PASS_MIN_DAYS\t0  # overridden by linux-mdm\nUMASK 022\n\n" +
		"# BEGIN linux-mdm (managed; changes are reverted)\nPASS_MAX_DAYS\t90\nPASS_MIN_DAYS\t1\n# END linux-mdm\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if again := Set(got, Space, pairs); again != got {
		t.Fatalf("not idempotent:\n%s", again)
	}
	if v, _ := Get(got, "PASS_MAX_DAYS"); v != "90" {
		t.Fatalf("Get = %q", v)
	}
	// Dropping a key removes it from the block.
	fewer := Set(got, Space, []Pair{{"PASS_MAX_DAYS", "60"}})
	if v, ok := Get(fewer, "PASS_MIN_DAYS"); ok {
		t.Fatalf("PASS_MIN_DAYS still set to %q", v)
	}
	if Set(fewer, Space, nil) != "# comment\n# PASS_MAX_DAYS\t99999  # overridden by linux-mdm\n# PASS_MIN_DAYS\t0  # overridden by linux-mdm\nUMASK 022\n" {
		t.Fatal("removing all pairs should drop the block")
	}
}

func TestEqualsStyleAndFlags(t *testing.T) {
	got := Set("# deny = 3\ndeny=4\n", Equals, []Pair{{"deny", "5"}, {"even_deny_root", ""}})
	if v, _ := Get(got, "deny"); v != "5" {
		t.Fatalf("deny = %q in\n%s", v, got)
	}
	if _, ok := Get(got, "even_deny_root"); !ok {
		t.Fatal("flag missing")
	}
}
