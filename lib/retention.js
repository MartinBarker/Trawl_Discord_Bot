// Keeps stored YouTube API data within the YouTube API Services Developer
// Policies (III.E.4): apart from the refresh token itself, nothing fetched from
// the API may be kept more than 30 days without being refreshed or deleted, and
// data for a revoked grant must be deleted.
//
// Once a day this re-fetches the cached channel name/ID and playlist titles for
// every stored user, which doubles as the check that their grant is still valid:
// users whose grant Google reports revoked are purged. As a backstop, any cached
// field that still couldn't be refreshed within MAX_AGE_DAYS is cleared. Each
// refresh costs 1 quota unit per user plus 1 per 50 playlists.
const cron = require('node-cron');
const db = require('../db');
const { youtubeClientFor, classifyError, purgeYouTubeData } = require('./youtube');

const MAX_AGE_DAYS = 30;
// Daily at 04:23 server time, plus once shortly after boot.
const CRON_EXPRESSION = '23 4 * * *';
const BOOT_DELAY_MS = 60 * 1000;

let running = false;

// Re-fetch one user's channel and target playlists. Returns 'refreshed',
// 'revoked' (data purged), or 'failed' (left for the next run).
async function refreshUser(discordUserId) {
  try {
    const youtube = await youtubeClientFor(discordUserId);
    if (!youtube) {
      // Playlist rows with no token behind them can't be refreshed or used.
      await purgeYouTubeData(discordUserId);
      return 'revoked';
    }

    const me = await youtube.channels.list({ part: ['snippet'], mine: true });
    const ch = me.data.items?.[0];
    await db.query(
      `UPDATE youtube_tokens
       SET youtube_channel_id = $2, youtube_channel_name = $3, refreshed_at = NOW()
       WHERE discord_user_id = $1`,
      [discordUserId, ch?.id || null, ch?.snippet?.title || null]
    );

    const { rows } = await db.query(
      'SELECT DISTINCT youtube_playlist_id AS id FROM scan_playlists WHERE discord_user_id = $1',
      [discordUserId]
    );
    const ids = rows.map(r => r.id);
    for (let i = 0; i < ids.length; i += 50) {
      const chunk = ids.slice(i, i + 50);
      const res = await youtube.playlists.list({ part: ['snippet'], id: chunk, maxResults: 50 });
      const titles = new Map((res.data.items || []).map(p => [p.id, p.snippet?.title || null]));
      for (const id of chunk) {
        // A deleted playlist keeps its id so the next push fails with the usual
        // "playlist no longer exists" message, but its title is dropped.
        await db.query(
          `UPDATE scan_playlists SET youtube_playlist_title = $3, refreshed_at = NOW()
           WHERE discord_user_id = $1 AND youtube_playlist_id = $2`,
          [discordUserId, id, titles.get(id) ?? null]
        );
      }
    }
    return 'refreshed';
  } catch (err) {
    const { reason, message } = classifyError(err);
    if (reason === 'invalid_grant') {
      await purgeYouTubeData(discordUserId);
      return 'revoked';
    }
    console.warn(`[retention] refresh failed for user ${discordUserId}: ${message}`);
    return 'failed';
  }
}

async function runRetention() {
  if (running) return;
  running = true;
  try {
    const { rows } = await db.query(
      'SELECT discord_user_id FROM youtube_tokens UNION SELECT discord_user_id FROM scan_playlists'
    );

    const counts = { refreshed: 0, revoked: 0, failed: 0 };
    for (const { discord_user_id } of rows) {
      counts[await refreshUser(discord_user_id)]++;
    }

    // Backstop: anything still unrefreshed at the limit loses its cached fields.
    // The token (allowed to be kept) and the playlist id (needed to keep pushing
    // to the same playlist) stay.
    const staleChannels = await db.query(
      `UPDATE youtube_tokens SET youtube_channel_id = NULL, youtube_channel_name = NULL
       WHERE refreshed_at < NOW() - make_interval(days => $1)
         AND (youtube_channel_id IS NOT NULL OR youtube_channel_name IS NOT NULL)`,
      [MAX_AGE_DAYS]
    );
    const staleTitles = await db.query(
      `UPDATE scan_playlists SET youtube_playlist_title = NULL
       WHERE refreshed_at < NOW() - make_interval(days => $1)
         AND youtube_playlist_title IS NOT NULL`,
      [MAX_AGE_DAYS]
    );

    console.log(
      `[retention] ${rows.length} user(s): ${counts.refreshed} refreshed, ` +
      `${counts.revoked} revoked and purged, ${counts.failed} failed; ` +
      `cleared ${staleChannels.rowCount} channel(s), ${staleTitles.rowCount} playlist title(s) past ${MAX_AGE_DAYS} days`
    );
  } catch (err) {
    console.error('[retention] run failed:', err);
  } finally {
    running = false;
  }
}

function startRetention() {
  setTimeout(runRetention, BOOT_DELAY_MS);
  cron.schedule(CRON_EXPRESSION, runRetention);
}

module.exports = { startRetention, runRetention, MAX_AGE_DAYS };
