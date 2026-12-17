package postgres

import (
	"context"
	"fmt"
	"strconv"

	"google.golang.org/protobuf/types/known/timestamppb"

	identityv1 "github.com/iBlog/iblog-ms-go-identity/gen/iblog/identity/v1"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/purge"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/ddd"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/user"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/msg"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/outbox"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/topics"
)

const producer = "identity"

// toOutbox maps the User aggregate's domain events to proto messages.
// version is the aggregate version after the first event; it grows by one per event.
func toOutbox(ctx context.Context, userID, firstVersion int64, events []ddd.Event) ([]outbox.Message, error) {
	var out []outbox.Message
	key := strconv.FormatInt(userID, 10)
	tp := msg.TraceParent(ctx)
	for i, e := range events {
		meta := msg.EventMeta(ctx, producer, e.EventName(), userID, firstVersion+int64(i))
		ev := &identityv1.UserEvent{Meta: meta}
		switch e := e.(type) {
		case user.Registered:
			ev.Event = &identityv1.UserEvent_Registered{Registered: &identityv1.UserRegistered{
				UserId: e.UserID, Username: string(e.Username), DisplayName: e.DisplayName,
				AvatarUrl: e.AvatarURL, Email: string(e.Email),
			}}
		case user.ProfileUpdated:
			ev.Event = &identityv1.UserEvent_ProfileUpdated{ProfileUpdated: &identityv1.ProfileUpdated{
				UserId: e.UserID, Username: string(e.Username), DisplayName: e.DisplayName,
				Bio: e.Bio, AvatarUrl: e.AvatarURL, PinnedPostId: e.PinnedPostID,
			}}
		case user.PasswordChanged:
			ev.Event = &identityv1.UserEvent_PasswordChanged{PasswordChanged: &identityv1.PasswordChanged{UserId: e.UserID}}
		case user.EmailVerified:
			ev.Event = &identityv1.UserEvent_EmailVerified{EmailVerified: &identityv1.EmailVerified{UserId: e.UserID}}
		case user.DeletionRequested:
			ev.Event = &identityv1.UserEvent_DeletionRequested{DeletionRequested: &identityv1.UserDeletionRequested{
				UserId: e.UserID, PurgeAt: timestamppb.New(e.PurgeAt),
			}}
			// Schedule the purge for the end of the grace period. The outbox
			// holds it until then; no separate delay queue is needed.
			out = append(out, outbox.Message{
				Topic: topics.IdentityPurgeCmd, Key: key, Type: "identity.purge.start", TraceParent: tp,
				AvailableAt: e.PurgeAt,
				Payload: &identityv1.PurgeCommand{
					Meta:    msg.CommandMeta(ctx, producer, "identity.purge.start", key),
					Command: &identityv1.PurgeCommand_Start{Start: &identityv1.StartPurge{UserId: e.UserID}},
				},
			})
		case user.DeletionCancelled:
			ev.Event = &identityv1.UserEvent_DeletionCancelled{DeletionCancelled: &identityv1.UserDeletionCancelled{UserId: e.UserID}}
		case user.Purged:
			ev.Event = &identityv1.UserEvent_Purged{Purged: &identityv1.UserPurged{UserId: e.UserID}}
		default:
			return nil, fmt.Errorf("identity: unmapped event %T", e)
		}
		out = append(out, outbox.Message{Topic: topics.IdentityUser, Key: key, Type: e.EventName(), Payload: ev, TraceParent: tp})
	}
	return out, nil
}

func purgeRequested(ctx context.Context, s *purge.Saga) outbox.Message {
	key := strconv.FormatInt(s.UserID, 10)
	return outbox.Message{
		Topic: topics.AccountPurge, Key: key, Type: "identity.purge.requested", TraceParent: msg.TraceParent(ctx),
		Payload: &identityv1.AccountPurgeEvent{
			Meta: msg.EventMeta(ctx, producer, "identity.purge.requested", s.UserID, 1),
			Event: &identityv1.AccountPurgeEvent_Requested{Requested: &identityv1.PurgeRequested{
				UserId: s.UserID, Participants: s.Participants,
			}},
		},
	}
}
