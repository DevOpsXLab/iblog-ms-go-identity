// Package consumers turns Kafka messages into identity use-case calls.
// Every handler here is idempotent at the domain level (repeated acks,
// repeated purge starts, repeated revocations change nothing), so no inbox
// row is needed.
package consumers

import (
	"context"
	"fmt"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"

	contentv1 "github.com/iBlog/iblog-ms-go-identity/gen/iblog/content/v1"
	identityv1 "github.com/iBlog/iblog-ms-go-identity/gen/iblog/identity/v1"
	moderationv1 "github.com/iBlog/iblog-ms-go-identity/gen/iblog/moderation/v1"
	"github.com/iBlog/iblog-ms-go-identity/internal/application"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/kafkax"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/topics"
)

type Handlers struct{ App *application.Service }

// Topics identity reads.
var Topics = []string{topics.IdentityPurgeCmd, topics.AccountPurge, topics.Moderation, topics.ContentPost}

func (h Handlers) Handle(ctx context.Context, rec *kgo.Record) error {
	switch kafkax.BaseTopic(rec.Topic) {
	case topics.IdentityPurgeCmd:
		var m identityv1.PurgeCommand
		if err := kafkax.Decode(rec, &m); err != nil {
			return err
		}
		if c := m.GetStart(); c != nil {
			return h.App.StartPurge(ctx, c.GetUserId())
		}
	case topics.AccountPurge:
		var m identityv1.AccountPurgeEvent
		if err := kafkax.Decode(rec, &m); err != nil {
			return err
		}
		if e := m.GetStepCompleted(); e != nil {
			return h.App.PurgeStepCompleted(ctx, e.GetUserId(), e.GetService())
		}
	case topics.Moderation:
		var m moderationv1.ModerationEvent
		if err := kafkax.Decode(rec, &m); err != nil {
			return err
		}
		if e := m.GetUserSanctioned(); e != nil {
			var until *time.Time
			if e.GetUntil() != nil {
				t := e.GetUntil().AsTime()
				until = &t
			}
			return h.App.UserSanctioned(ctx, e.GetUserId(), until, rec.Timestamp)
		}
		if e := m.GetSanctionLifted(); e != nil {
			return h.App.SanctionLifted(ctx, e.GetUserId(), rec.Timestamp)
		}
	case topics.ContentPost:
		var m contentv1.PostEvent
		if err := kafkax.Decode(rec, &m); err != nil {
			return err
		}
		if e := m.GetDeleted(); e != nil {
			return h.App.PostDeleted(ctx, e.GetAuthorId(), e.GetPostId())
		}
	default:
		return kafkax.Permanent(fmt.Errorf("identity: unexpected topic %s", rec.Topic))
	}
	return nil // event types identity does not care about
}
