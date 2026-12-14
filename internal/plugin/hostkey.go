package plugin

import (
	"context"
	"fmt"
	"time"

	"github.com/CautiousCapsLock/certsmith/internal/model"
)

// HostKeyError is an SSH server whose identity is not trusted (yet). It carries what the server
// presented, so the user can be asked about exactly the key that was refused.
type HostKeyError struct{ Info CertInfo }

func (e *HostKeyError) Error() string {
	return fmt.Sprintf("the SSH host key of %s is not trusted (%s)", e.Info.Endpoint, e.Info.Display)
}

// RecordExec notes one command run over SSH: its name, and its arguments as detail. What was sent to it
// or answered is never kept.
func RecordExec(ctx context.Context, host, command, detail string, exit int, took time.Duration, err error) {
	t := TraceFrom(ctx)
	if t == nil {
		return
	}
	c := model.APICall{Time: time.Now().Add(-took), Method: "SSH", Host: host, Path: command, Detail: detail, Proto: "ssh", Exit: exit,
		Failed: exit != 0, Millis: took.Milliseconds()}
	if err != nil {
		c.Error = model.Clip(err.Error())
	}
	t.add(c)
}
