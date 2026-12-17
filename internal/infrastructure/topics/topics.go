// Package topics names every Kafka topic. Event topics end in .v1, command
// topics in .cmd.v1. Retry and dead-letter topics are derived with Retry and DLQ.
package topics

import "time"

const (
	IdentityUser = "identity.user.v1"
	AccountPurge = "account.purge.v1"
	ContentPost  = "content.post.v1"
	Publication  = "publication.v1"
	Engagement   = "engagement.v1"
	Social       = "social.v1"
	Moderation   = "moderation.v1"
	Track        = "analytics.track.v1"
	MediaAsset   = "media.asset.v1"

	IdentityPurgeCmd     = "identity.purge.cmd.v1"
	ContentPublishCmd    = "content.publish.cmd.v1"
	SocialFanoutCmd      = "social.fanout.cmd.v1"
	NotificationEmailCmd = "notification.email.cmd.v1"
	MediaThumbnailCmd    = "media.thumbnail.cmd.v1"
	AnalyticsRollupCmd   = "analytics.rollup.cmd.v1"
)

// RetryStages are the delays a failed command waits through before the DLQ.
var RetryStages = []time.Duration{30 * time.Second, 5 * time.Minute}

// Retry is the topic for retry stage i of a command topic.
func Retry(topic string, i int) string { return topic + ".retry." + RetryStages[i].String() }

// DLQ is where a message lands after the last retry, per consumer group.
func DLQ(topic, group string) string { return topic + ".dlq." + group }
