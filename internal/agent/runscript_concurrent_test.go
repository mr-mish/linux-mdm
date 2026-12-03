package agent

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestRunScriptConcurrent(t *testing.T) {
	run := RunScript(t.TempDir())
	var wg sync.WaitGroup
	errs := make(chan error, 400)
	for i := 0; i < 400; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := run(context.Background(), "#!/bin/sh\necho ok\n", 10*time.Second); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestInterpreter(t *testing.T) {
	for script, want := range map[string]string{
		"echo hi":                           "/bin/sh []",
		"#!/bin/bash\necho":                 "/bin/bash []",
		"#! /usr/bin/env python3 \nprint()": "/usr/bin/env [python3]",
		"#!/bin/sh -e -u\n":                 "/bin/sh [-e -u]",
		"#!\n":                              "/bin/sh []",
	} {
		name, args := interpreter(script)
		if got := fmt.Sprint(name, " ", args); got != want {
			t.Errorf("%q: got %s, want %s", script, got, want)
		}
	}
}
