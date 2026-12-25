//! Validates user-provided data to be valid (to some extent, as it only has limited info due to using YouTube's RSS feeds)

use std::cmp::max;
use std::collections::{HashMap, HashSet};

use diesel_async::pooled_connection::bb8::PooledConnection;
use futures_util::{StreamExt, TryStreamExt};
use itertools::Itertools;

use crate::{
    CONFIG, DbConnection, WebData,
    database::{
        channel::get_channel_by_id, public_playlist::get_public_playlist_by_id,
        video::get_video_by_id,
    },
    dto::{CreateVideo, ExtendedPlaylist, ExtendedPublicPlaylist},
    get_db_conn,
    handlers::{HandlerError, HandlerResult},
    models::{Channel, Video},
};

use ytrss::{RssChannel, RssPlaylist};

const ALLOWED_THUMBNAIL_DOMAINS: [&str; 5] = [
    "youtube.com",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "googleusercontent.com",
];

/// How many feeds one request loads from YouTube at the same time.
const CONCURRENT_FEEDS: usize = 8;

fn verify_image_url(image_url: &str) -> bool {
    if image_url.is_empty() {
        return true;
    }

    let Ok(url) = url::Url::parse(image_url) else {
        return false;
    };

    // Clients load these URLs, so do not store plaintext or exotic schemes.
    if url.scheme() != "https" {
        return false;
    }

    let Some(host) = url.host_str() else {
        return false;
    };

    // Match on label boundaries. A plain `ends_with` would also accept
    // attacker-registrable domains such as `evil-youtube.com`.
    ALLOWED_THUMBNAIL_DOMAINS.iter().any(|domain| {
        host == *domain
            || host
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn alphanumeric_words(s: &str) -> Vec<String> {
    s.trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .split(" ")
        .map(|w| w.trim().to_string())
        .collect_vec()
}

/// Checks whether the titles look somewhat similar.
fn approx_cmp_title(a: &str, b: &str) -> bool {
    let a_words = alphanumeric_words(a);
    let b_words = alphanumeric_words(b);

    let max_word_count = max(a_words.len(), b_words.len());
    let mut matching_words = 0;
    for a_word in &a_words {
        for b_word in &b_words {
            if a_word.contains(b_word) || b_word.contains(a_word) {
                matching_words += 1;
                break;
            }
        }
    }

    matching_words >= 1 && matching_words > max_word_count / 3
}

async fn is_channel_validation_required(
    conn: &mut DbConnection,
    channel: &Channel,
) -> HandlerResult<bool> {
    if !CONFIG.validate_submitted_metadata {
        return Ok(false);
    }

    // verification is only required if the channel doesn't exist yet or has changed since then
    Ok(get_channel_by_id(conn, &channel.id).await?.as_ref() != Some(channel))
}

/// Check the channels that differ from their stored copy against YouTube, and
/// give them their canonical name.
///
/// Takes the pooled connection to return it before the network round-trips, so
/// that a batch of slow ones never occupies it.
pub async fn validate_channels(
    mut conn: PooledConnection<'_, DbConnection>,
    channels: &mut [Channel],
) -> HandlerResult<()> {
    let mut changed = Vec::new();
    for channel in channels {
        if is_channel_validation_required(&mut conn, channel).await? {
            changed.push(channel);
        }
    }
    drop(conn);

    let feeds = fetch_channel_feeds(changed.iter().map(|channel| channel.id.clone())).await?;
    for channel in changed {
        *channel = validate_channel_information(channel.clone(), &feeds[&channel.id])
            .map_err(|_| HandlerError::ValidationError)?;
    }
    Ok(())
}

/// Load the feeds of all given channels, by channel ID.
async fn fetch_channel_feeds(
    channel_ids: impl Iterator<Item = String>,
) -> HandlerResult<HashMap<String, RssChannel>> {
    futures_util::stream::iter(channel_ids.unique())
        .map(async |id| match fetch_channel_feed(&id).await {
            Ok(feed) => Ok((id, feed)),
            Err(_) => Err(HandlerError::YouTubeConnectError),
        })
        .buffer_unordered(CONCURRENT_FEEDS)
        .try_collect()
        .await
}

#[cfg(not(test))]
async fn fetch_channel_feed(channel_id: &str) -> Result<RssChannel, ytrss::YouTubeError> {
    RssChannel::fetch_from_channel_id(channel_id).await
}

/// YouTube's feeds fail intermittently with 404 and 500 responses, so tests
/// serve the feed of [`test::FEED_CHANNEL`] instead, and no other.
#[cfg(test)]
async fn fetch_channel_feed(channel_id: &str) -> Result<RssChannel, ytrss::YouTubeError> {
    let (id, name) = test::FEED_CHANNEL;
    if channel_id != id {
        return Err(ytrss::YouTubeError::ConnectionError);
    }
    RssChannel::from_xml(&test::feed("channel", id, name))
}

/// Validate if the provided channel information is valid.
/// If yes, the method returns an `Ok` result. If not, the method returns an `Err`
fn validate_channel_information(
    mut channel: Channel,
    rss_channel: &RssChannel,
) -> Result<Channel, String> {
    if let Some(ref avatar) = channel.avatar
        && !verify_image_url(avatar)
    {
        return Err("invalid channel avatar provided".to_string());
    }

    if !approx_cmp_title(rss_channel.name(), &channel.name) {
        return Err("invalid channel information provided".to_string());
    }

    channel.name = rss_channel.name().to_string();
    Ok(channel)
}

/// What a feed confirmed about a video.
#[derive(Clone, Copy)]
pub struct Verified {
    pub channel: bool,
    pub video: bool,
}

/// Check the videos that differ from their stored copy against the feeds of
/// their channels, and give every video the canonical name of its channel.
///
/// Takes the pooled connection to return it before the network round-trips, so
/// that a batch of slow ones never occupies it.
///
/// Returns, per video, what may replace a stored copy. Other video metadata is
/// client-supplied, and videos are shared between accounts, so callers must only
/// insert those when no copy exists yet.
pub async fn validate_videos(
    mut conn: PooledConnection<'_, DbConnection>,
    videos: &mut [CreateVideo],
) -> HandlerResult<Vec<Verified>> {
    if !CONFIG.validate_submitted_metadata {
        let verified = Verified {
            channel: true,
            video: true,
        };
        return Ok(vec![verified; videos.len()]);
    }

    let mut changed = Vec::with_capacity(videos.len());
    let mut unverified_channels = HashSet::new();
    for video in videos.iter() {
        let stored = get_video_by_id(&mut conn, &video.id).await?;
        let video_changed = stored.is_none_or(|stored| Video::from(video) != stored);
        if video_changed {
            unverified_channels.insert(video.uploader.id.clone());
        }
        changed.push(video_changed);
    }
    for channel in videos.iter().map(|video| &video.uploader).unique() {
        if !unverified_channels.contains(&channel.id)
            && is_channel_validation_required(&mut conn, channel).await?
        {
            unverified_channels.insert(channel.id.clone());
        }
    }
    drop(conn);

    let feeds = fetch_channel_feeds(unverified_channels.into_iter()).await?;
    videos
        .iter_mut()
        .zip(changed)
        .map(|(video, changed)| match feeds.get(&video.uploader.id) {
            Some(feed) => Ok(Verified {
                channel: true,
                video: validate_video_against_feed(video, changed, feed)?,
            }),
            // Both equalled their stored copies, but another request may have
            // corrected those since.
            None => Ok(Verified {
                channel: false,
                video: false,
            }),
        })
        .collect()
}

/// Returns whether the feed confirmed the video, see [`validate_videos`].
fn validate_video_against_feed(
    video: &mut CreateVideo,
    changed: bool,
    channel_rss: &RssChannel,
) -> HandlerResult<bool> {
    // Callers persist each video's own uploader, so it must carry the
    // canonical channel rather than the submitted one.
    video.uploader = validate_channel_information(video.uploader.clone(), channel_rss)
        .map_err(|_| HandlerError::ValidationError)?;

    // Matching the stored copy when it was read doesn't make it verified:
    // another entry or request may have corrected that copy since.
    if !changed {
        return Ok(false);
    }

    let validated = validate_video_information(video.clone(), channel_rss)
        .map_err(|_| HandlerError::ValidationError)?;
    let confirmed = validated.is_some();
    if let Some(validated) = validated {
        *video = validated;
    }
    Ok(confirmed)
}

/// Returns the video with its metadata taken from the RSS feed, or [None] if
/// the feed doesn't contain it and the metadata therefore can't be verified.
///
/// You should use the resulting [CreateVideo] for doing any further actions with the video,
/// because its metadata is more accurate.
fn validate_video_information(
    video_data: CreateVideo,
    rss_channel: &RssChannel,
) -> Result<Option<CreateVideo>, String> {
    // validate thumbnail URL
    if !verify_image_url(&video_data.thumbnail_url) {
        return Err("invalid channel information provided".to_string());
    }

    // The feed only lists a channel's latest uploads, so older videos are
    // legitimately missing from it.
    let Some(rss_video) = rss_channel.find_video(&video_data.id) else {
        return Ok(None);
    };

    let mut video_data = video_data;
    video_data.title = rss_video.title().to_string();
    video_data.upload_date = rss_video.date().timestamp_millis();
    video_data.thumbnail_url = rss_video.thumbnail_url().to_string();

    Ok(Some(video_data))
}

pub async fn validate_public_playlist_information_if_changed(
    pool: &WebData,
    playlist: ExtendedPublicPlaylist,
) -> HandlerResult<ExtendedPublicPlaylist> {
    if !CONFIG.validate_submitted_metadata {
        return Ok(playlist);
    }

    let rss_playlist = RssPlaylist::fetch_from_playlist_id(&playlist.playlist.id)
        .await
        .map_err(|_| HandlerError::YouTubeConnectError)?;

    validate_playlist_owner(&playlist.uploader, &rss_playlist)?;

    let mut conn = get_db_conn!(pool);
    let mut uploader = playlist.uploader.clone();
    if is_channel_validation_required(&mut conn, &uploader).await? {
        uploader = validate_channel_information(uploader, &rss_playlist.to_channel())
            .map_err(|_| HandlerError::ValidationError)?;
    }

    // verification is only required if the channel doesn't exist yet or has changed since then
    if let Some(existing_playlist) =
        get_public_playlist_by_id(&mut conn, &playlist.playlist.id).await?
        && playlist.playlist == ExtendedPlaylist::from_public_playlist(&existing_playlist)
    {
        return Ok(ExtendedPublicPlaylist {
            playlist: playlist.playlist,
            uploader,
        });
    }

    let validated_playlist = validate_playlist_information(playlist.playlist, &rss_playlist)
        .map_err(|_| HandlerError::ValidationError)?;

    Ok(ExtendedPublicPlaylist {
        playlist: validated_playlist,
        uploader,
    })
}

/// Bind the submitted uploader to the playlist's owner before trusting its name.
///
/// The name is the only author detail compared otherwise, so without this any
/// playlist would vouch for metadata of an arbitrary, shared channel.
fn validate_playlist_owner(uploader: &Channel, rss_playlist: &RssPlaylist) -> HandlerResult<()> {
    if rss_playlist.channel_id() != Some(uploader.id.as_str()) {
        return Err(HandlerError::ValidationErrorWithContext(
            "uploader doesn't own the playlist".to_string(),
        ));
    }

    Ok(())
}

// Update the given playlist based on the playlist's RSS feed.
// This can only validate the title as that's the only info available in the channel.
fn validate_playlist_information(
    mut playlist: ExtendedPlaylist,
    feed_rss: &RssPlaylist,
) -> Result<ExtendedPlaylist, String> {
    if let Some(video_count) = playlist.video_count
        && feed_rss.video_count() > video_count as usize
    {
        return Err("video count is less than actual amount of videos".to_string());
    }

    playlist.title = feed_rss.title().to_string();
    Ok(playlist)
}

#[cfg(test)]
pub(crate) mod test {
    use ytrss::{RssChannel, RssPlaylist};

    use crate::{
        dto::{CreateVideo, ExtendedPlaylist},
        models::Channel,
        validation::{
            validate_channel_information, validate_playlist_information, validate_playlist_owner,
            validate_video_against_feed, validate_video_information, verify_image_url,
        },
    };

    /// The channel whose feed handlers can fetch in tests, and its canonical name.
    pub(crate) const FEED_CHANNEL: (&str, &str) = ("UC_feed_channel", "Canonical Feed Channel");

    /// A feed as served by YouTube, with one video entry.
    pub(crate) fn feed(kind: &str, owner_id: &str, owner_name: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns:yt="http://www.youtube.com/xml/schemas/2015" xmlns:media="http://search.yahoo.com/mrss/" xmlns="http://www.w3.org/2005/Atom">
 <id>yt:{kind}</id>
 <title>{owner_name}</title>
 <author>
  <name>{owner_name}</name>
  <uri>https://www.youtube.com/channel/{owner_id}</uri>
 </author>
 <entry>
  <id>yt:video:in_feed</id>
  <yt:videoId>in_feed</yt:videoId>
  <yt:channelId>{owner_id}</yt:channelId>
  <title>Real Title</title>
  <published>2026-10-01T00:00:00+00:00</published>
  <media:group>
   <media:title>Real Title</media:title>
   <media:thumbnail url="https://i1.ytimg.com/vi/in_feed/hqdefault.jpg" width="480" height="360"/>
  </media:group>
 </entry>
</feed>"#
        )
    }

    fn channel_feed() -> RssChannel {
        RssChannel::from_xml(&feed("channel", "UC_channel", "Canonical Name")).unwrap()
    }

    fn video(id: &str, uploader: Channel) -> CreateVideo {
        CreateVideo {
            id: id.to_owned(),
            title: "Forged Title".to_owned(),
            // older than everything in the feed
            upload_date: 0,
            thumbnail_url: "https://i1.ytimg.com/vi/forged/hqdefault.jpg".to_owned(),
            duration: 60,
            uploader,
        }
    }

    /// Regression test: a submitted upload date older than the feed skipped the
    /// lookup, so forged metadata for a video in the feed was accepted.
    #[test]
    fn videos_in_the_feed_take_its_metadata() {
        let validated = validate_video_information(
            video("in_feed", channel("UC_channel", "Canonical")),
            &channel_feed(),
        )
        .unwrap()
        .expect("the video is in the feed");

        assert_eq!(validated.title, "Real Title");
        assert_eq!(
            validated.thumbnail_url,
            "https://i1.ytimg.com/vi/in_feed/hqdefault.jpg"
        );
        assert_eq!(validated.upload_date, 1_790_812_800_000);
    }

    /// Regression test: videos missing from the feed were reported as valid, so
    /// their unverified metadata replaced the shared copy.
    #[test]
    fn videos_missing_from_the_feed_are_unverified() {
        let unverified = video("elsewhere", channel("UC_channel", "Canonical"));

        assert!(
            validate_video_information(unverified, &channel_feed())
                .unwrap()
                .is_none()
        );
    }

    /// Regression test: only the grouped channel was normalized, while callers
    /// persisted each video's uploader with the submitted name.
    #[test]
    fn validated_videos_carry_the_canonical_uploader() {
        let feed = channel_feed();
        for (id, changed, confirmed) in [
            ("in_feed", true, true),
            ("elsewhere", true, false),
            ("stored", false, false),
        ] {
            let mut video = video(id, channel("UC_channel", "canonical"));

            assert_eq!(
                validate_video_against_feed(&mut video, changed, &feed).unwrap(),
                confirmed,
                "{id}"
            );
            assert_eq!(video.uploader.name, "Canonical Name", "{id}");
        }
    }

    /// Regression test: a playlist's author name vouched for any submitted
    /// channel ID.
    #[test]
    fn playlist_uploader_must_own_the_playlist() {
        let playlist = RssPlaylist::from_xml(&feed("playlist", "UC_owner", "Owner")).unwrap();

        assert!(validate_playlist_owner(&channel("UC_owner", "Owner"), &playlist).is_ok());
        assert!(validate_playlist_owner(&channel("UC_victim", "Owner"), &playlist).is_err());
    }

    fn channel(id: &str, name: &str) -> Channel {
        Channel {
            id: id.to_owned(),
            name: name.to_owned(),
            avatar: Some("https://i1.ytimg.com/vi/x/hqdefault.jpg".to_owned()),
            verified: false,
        }
    }

    #[test]
    fn test_image_url_validator() {
        assert!(verify_image_url(
            "https://i1.ytimg.com/vi/hTC6Xa5TrRc/hqdefault.jpg"
        ));
        assert!(verify_image_url(
            "https://ytimg.com/vi/hTC6Xa5TrRc/hqdefault.jpg"
        ));
        assert!(!verify_image_url(
            "https://mydomain.com/vi/hTC6Xa5TrRc/hqdefault.jpg"
        ));
        // suffix matches that are not label boundaries must be rejected
        assert!(!verify_image_url("https://evil-youtube.com/a.jpg"));
        assert!(!verify_image_url("https://notytimg.com/a.jpg"));
        assert!(!verify_image_url("https://ytimg.com.evil.net/a.jpg"));
        // real subdomains are still accepted
        assert!(verify_image_url("https://yt3.googleusercontent.com/a.jpg"));
        // only https, since clients load whatever is stored here
        assert!(!verify_image_url("http://i1.ytimg.com/vi/x/hqdefault.jpg"));
        assert!(!verify_image_url("ftp://i1.ytimg.com/vi/x/hqdefault.jpg"));
    }

    #[test]
    fn test_channel_validator() {
        let channel_rss = channel_feed();
        let submitted = |name: &str, avatar: &str| Channel {
            id: "UC_channel".to_string(),
            name: name.to_string(),
            avatar: Some(avatar.to_string()),
            verified: true,
        };

        assert!(
            validate_channel_information(
                submitted("Canonical Name", "https://i1.ytimg.com/vi/x/hqdefault.jpg"),
                &channel_rss
            )
            .is_ok()
        );
        assert!(
            validate_channel_information(
                submitted(
                    "Canonical Name",
                    "https://i1.example.com/vi/x/hqdefault.jpg"
                ),
                &channel_rss
            )
            .is_err()
        );
        assert!(
            validate_channel_information(
                submitted(
                    "Wrong channel name",
                    "https://i1.ytimg.com/vi/x/hqdefault.jpg"
                ),
                &channel_rss
            )
            .is_err()
        );
    }

    #[test]
    fn test_channel_validator_mismatching_uploader_names() {
        // the RSS uploader name is different to the one on the web UI
        let channel_rss =
            RssChannel::from_xml(&feed("channel", "UC_channel", "Junya.じゅんや")).unwrap();

        assert!(
            validate_channel_information(
                Channel {
                    id: "UC_channel".to_string(),
                    name: "Junya Official Channel".to_string(),
                    avatar: Some("https://yt3.googleusercontent.com/a.jpg".to_string()),
                    verified: true,
                },
                &channel_rss
            )
            .is_ok()
        );
    }

    #[test]
    fn test_playlist_validator() {
        let playlist_rss =
            RssPlaylist::from_xml(&feed("playlist", "UC_owner", "Playlist Title")).unwrap();
        let playlist = |video_count| ExtendedPlaylist {
            id: "PL_playlist".to_string(),
            title: "Submitted Title".to_string(),
            description: "".to_string(),
            thumbnail_url: Some("https://i.ytimg.com/vi/in_feed/hqdefault.jpg".to_string()),
            video_count: Some(video_count),
        };

        assert_eq!(
            validate_playlist_information(playlist(120), &playlist_rss)
                .unwrap()
                .title,
            "Playlist Title"
        );
        // impossible video count because the feed holds a video
        assert!(validate_playlist_information(playlist(0), &playlist_rss).is_err());
    }
}
