package kafkax

import (
	"testing"

	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/topics"
)

func TestSplitRetry(t *testing.T) {
	cases := []struct {
		in    string
		base  string
		stage int
	}{
		{topics.ContentPost, topics.ContentPost, -1},
		{topics.Retry(topics.ContentPost, 0), topics.ContentPost, 0},
		{topics.Retry(topics.NotificationEmailCmd, 1), topics.NotificationEmailCmd, 1},
		{"x.retry.weird", "x.retry.weird", -1},
	}
	for _, c := range cases {
		base, stage := splitRetry(c.in)
		if base != c.base || stage != c.stage {
			t.Errorf("splitRetry(%q) = %q,%d want %q,%d", c.in, base, stage, c.base, c.stage)
		}
	}
}
