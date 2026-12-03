// M2 viewer stats checks: real fps / bitrate / RTT accounting behind the
// control-socket `stats` command and the periodic `viewer-stats: {...}` log.
//
// Pure logic only (viewer/stats_math.h, viewer/viewer_stats.cpp,
// gui/runtime/viewer_stats_provider.cpp): no Slint, no MiniRTC, no sockets.
// Deterministic: every observation below is hand-built from counters.
//
// xmake b viewer_stats_test && xmake r viewer_stats_test
#include <chrono>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "runtime/viewer_stats_provider.h"
#include "viewer/stats_math.h"
#include "viewer/viewer_stats.h"

namespace {

using crossdesk::gui_detail::BuildViewerStats;
using crossdesk::gui_detail::ViewerStatsObservation;
using crossdesk::viewer::FpsFromFrames;
using crossdesk::viewer::KbpsFromBitsPerSecond;
using crossdesk::viewer::ViewerStats;

int g_failures = 0;

void Check(bool condition, const std::string& message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << "\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

void CheckEq(long long actual, long long expected, const std::string& message) {
  if (actual != expected) {
    std::cerr << "FAIL: " << message << " (got " << actual << ", want "
              << expected << ")\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

void CheckStr(const std::string& actual, const std::string& expected,
              const std::string& message) {
  if (actual != expected) {
    std::cerr << "FAIL: " << message << " (got \"" << actual << "\", want \""
              << expected << "\")\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

using std::chrono::milliseconds;
using std::chrono::nanoseconds;

// --- fps window boundaries ---------------------------------------------------

void TestFpsFromFrames() {
  // 1s window: frames / seconds, rounded.
  CheckEq(FpsFromFrames(0, std::chrono::seconds(1)), 0,
          "fps: zero frames is zero");
  CheckEq(FpsFromFrames(60, std::chrono::seconds(1)), 60,
          "fps: 60 frames in 1s");
  CheckEq(FpsFromFrames(59, milliseconds(1000)), 59,
          "fps: 59 frames in 1s");
  CheckEq(FpsFromFrames(1, std::chrono::seconds(1)), 1,
          "fps: single frame in 1s");
  // Rounding: 119 frames / 2s = 59.5 -> 60 (half away from zero).
  CheckEq(FpsFromFrames(119, milliseconds(2000)), 60,
          "fps: 59.5 rounds up");
  CheckEq(FpsFromFrames(117, milliseconds(2000)), 59,
          "fps: 58.5 rounds up / 58.4 stays");
  // Windows shorter than 1s are allowed (e.g. first sample or resume window).
  CheckEq(FpsFromFrames(30, milliseconds(500)), 60,
          "fps: 30 frames in 500ms is 60 fps");
  CheckEq(FpsFromFrames(1, milliseconds(16)), 63,
          "fps: 1 frame in 16ms is 62.5 -> 63");
  CheckEq(FpsFromFrames(1, milliseconds(1'000'000)), 0,
          "fps: 0.001 fps rounds to zero");
  // Degenerate windows cannot divide by zero or produce negative rates.
  CheckEq(FpsFromFrames(100, nanoseconds(0)), 0, "fps: zero window -> 0");
  CheckEq(FpsFromFrames(100, milliseconds(-5)), 0,
          "fps: negative window -> 0 (clock reset)");
  CheckEq(FpsFromFrames(0, nanoseconds(0)), 0,
          "fps: empty window and no frames -> 0");
  // Absurd inputs saturate instead of overflowing.
  CheckEq(FpsFromFrames(std::numeric_limits<uint64_t>::max(), nanoseconds(1)),
          std::numeric_limits<int>::max(),
          "fps: huge rate saturates at INT_MAX");
  CheckEq(FpsFromFrames(1000, nanoseconds(1)), std::numeric_limits<int>::max(),
          "fps: 1000 frames per ns saturates");
}

// --- kbps conversion / boundaries -------------------------------------------

void TestKbpsFromBitsPerSecond() {
  CheckEq(KbpsFromBitsPerSecond(0), 0, "kbps: 0 bit/s -> 0");
  CheckEq(KbpsFromBitsPerSecond(499), 0, "kbps: 499 bit/s -> 0");
  CheckEq(KbpsFromBitsPerSecond(500), 1, "kbps: 500 bit/s -> 1 (round up)");
  CheckEq(KbpsFromBitsPerSecond(1499), 1, "kbps: 1499 bit/s -> 1");
  CheckEq(KbpsFromBitsPerSecond(1500), 2, "kbps: 1500 bit/s -> 2");
  CheckEq(KbpsFromBitsPerSecond(1'000'000), 1000, "kbps: 1 Mbit/s -> 1000");
  CheckEq(KbpsFromBitsPerSecond(8'000'000), 8000,
          "kbps: 8 Mbit/s -> 8000");
  // MiniRTC bitrate is uint32; the maximum still rounds without overflow.
  CheckEq(KbpsFromBitsPerSecond(4'294'967'295ull), 4'294'967,
          "kbps: uint32 max bitrate");
  CheckEq(KbpsFromBitsPerSecond(std::numeric_limits<uint64_t>::max()),
          std::numeric_limits<int>::max(),
          "kbps: huge input saturates at INT_MAX");
}

// --- observation -> snapshot mapping ---------------------------------------

ViewerStatsObservation ConnectedObservation() {
  ViewerStatsObservation observation;
  observation.connected = true;
  observation.connection = "connected";
  observation.traversal = "p2p";
  observation.decoded_fps = 58;
  observation.render_fps = 57;
  observation.target_fps = 60;
  observation.width = 1920;
  observation.height = 1080;
  observation.has_transport_report = true;
  observation.stats_age_ms = 420;
  observation.rtt_raw_ms = 18.399999618530273;
  observation.rtt_smoothed_ms = 17.6;
  observation.total_in_bps = 8'123'000;
  observation.video_in_bps = 7'900'000;
  observation.audio_in_bps = 96'000;
  observation.data_in_bps = 21'000;
  observation.total_out_bps = 34'000;
  observation.video_loss_fraction = 0.0123;
  observation.video_rtp_packets = 1234;
  observation.audio_rtp_packets = 567;
  observation.srtp = true;
  observation.uptime_ms = 65432;
  observation.local_endpoint = "10.0.0.2:41234";
  observation.remote_endpoint = "10.0.0.9:50000";
  return observation;
}

void TestBuildViewerStats() {
  // Connected with a fresh report: every measured field is populated.
  const auto live = BuildViewerStats(ConnectedObservation());
  Check(live.connected, "build: connected flag");
  CheckStr(live.connection, "connected", "build: connection state");
  CheckStr(live.traversal, "p2p", "build: traversal");
  CheckEq(live.fps, 58, "build: fps is the decoded rate");
  CheckEq(live.render_fps.value_or(-1), 57, "build: render fps");
  CheckEq(live.target_fps.value_or(-1), 60, "build: target fps");
  CheckEq(live.kbps, 8123, "build: total kbps rounded from bit/s");
  CheckEq(live.video_kbps.value_or(-1), 7900, "build: video kbps");
  CheckEq(live.audio_kbps.value_or(-1), 96, "build: audio kbps");
  CheckEq(live.data_kbps.value_or(-1), 21, "build: data kbps");
  CheckEq(live.outbound_kbps.value_or(-1), 34, "build: outbound kbps");
  CheckEq(live.rtt_ms, 18, "build: legacy rtt_ms rounded");
  Check(live.rtt_raw_ms.has_value() &&
            *live.rtt_raw_ms > 18.39 && *live.rtt_raw_ms < 18.41,
        "build: raw rtt keeps the transport sample");
  Check(live.rtt_smoothed_ms.has_value() &&
            *live.rtt_smoothed_ms > 17.59 && *live.rtt_smoothed_ms < 17.61,
        "build: smoothed rtt");
  Check(live.video_loss_pct.has_value() &&
            *live.video_loss_pct > 1.229 && *live.video_loss_pct < 1.231,
        "build: video loss fraction -> percent");
  CheckEq(static_cast<long long>(live.video_rtp_packets.value_or(0)), 1234,
          "build: video rtp packet counter");
  CheckEq(static_cast<long long>(live.audio_rtp_packets.value_or(0)), 567,
          "build: audio rtp packet counter");
  Check(live.srtp.value_or(false), "build: srtp from transport report");
  CheckEq(live.uptime_ms.value_or(-1), 65432, "build: uptime");
  CheckEq(live.width, 1920, "build: width");
  CheckEq(live.height, 1080, "build: height");
  CheckStr(live.local_endpoint, "10.0.0.2:41234",
           "build: local endpoint on p2p");
  CheckStr(live.remote_endpoint, "10.0.0.9:50000",
           "build: remote endpoint on p2p");

  // Relay: endpoints are not meaningful, rates/RTT still are.
  auto relay = ConnectedObservation();
  relay.traversal = "relay";
  const auto relayed = BuildViewerStats(relay);
  CheckStr(relayed.traversal, "relay", "build: relay traversal");
  Check(relayed.local_endpoint.empty() && relayed.remote_endpoint.empty(),
        "build: relay drops direct endpoints");
  CheckEq(relayed.kbps, 8123, "build: relay keeps the received rate");

  // Connected but no transport report yet: rates/RTT/encryption unavailable.
  auto no_report = ConnectedObservation();
  no_report.has_transport_report = false;
  no_report.stats_age_ms.reset();
  const auto waiting = BuildViewerStats(no_report);
  Check(waiting.connected, "build: no-report session is still connected");
  CheckEq(waiting.kbps, 0, "build: no report -> legacy kbps is 0");
  CheckEq(waiting.rtt_ms, 0, "build: no report -> legacy rtt_ms is 0");
  Check(!waiting.video_kbps && !waiting.audio_kbps && !waiting.data_kbps &&
            !waiting.outbound_kbps,
        "build: no report -> per-media kbps null");
  Check(!waiting.rtt_raw_ms && !waiting.rtt_smoothed_ms,
        "build: no report -> rtt null");
  Check(!waiting.srtp, "build: no report -> srtp unknown, not guessed");
  Check(!waiting.stats_age_ms, "build: no report -> stats age null");
  Check(!waiting.video_loss_pct, "build: no report -> loss null");
  Check(waiting.uptime_ms.has_value(), "build: uptime does not need a report");

  // Disconnected: transport-derived fields are all unavailable.
  auto offline = ConnectedObservation();
  offline.connected = false;
  offline.connection = "closed";
  const auto closed = BuildViewerStats(offline);
  Check(!closed.connected, "build: disconnected flag");
  CheckEq(closed.kbps, 0, "build: disconnected -> kbps 0");
  CheckEq(closed.rtt_ms, 0, "build: disconnected -> rtt_ms 0");
  Check(!closed.uptime_ms, "build: disconnected -> uptime null");
  Check(!closed.video_kbps && !closed.srtp,
        "build: disconnected -> transport fields null");

  // Bad samples: negative RTT and non-finite loss are treated as unavailable.
  auto bad = ConnectedObservation();
  bad.rtt_raw_ms = -1.0;
  bad.rtt_smoothed_ms.reset();
  bad.video_loss_fraction = std::numeric_limits<double>::quiet_NaN();
  const auto guarded = BuildViewerStats(bad);
  Check(!guarded.rtt_raw_ms, "build: negative rtt sample is unavailable");
  CheckEq(guarded.rtt_ms, 0, "build: negative rtt sample -> legacy 0");
  Check(!guarded.video_loss_pct, "build: non-finite loss sample is null");

  // Zero-length counters: 0 is a valid value once a report exists.
  auto zero = ConnectedObservation();
  zero.decoded_fps.reset();
  zero.total_in_bps = 0;
  zero.render_fps = -3;  // defensive: never expose a negative render fps
  const auto quiet = BuildViewerStats(zero);
  CheckEq(quiet.fps, 0, "build: missing decode fps -> legacy fps 0");
  Check(quiet.video_kbps.has_value() && *quiet.video_kbps == 7900,
        "build: partial report still exposes video rate");
  CheckEq(quiet.kbps, 0, "build: reported zero rate is a real 0");
  CheckEq(quiet.render_fps.value_or(-1), 0,
          "build: negative render fps clamps to 0");
}

// --- wire payload -----------------------------------------------------------

const char* const kPayloadKeys[] = {
    "stats_version",      "fps",              "kbps",
    "rtt_ms",             "connected",        "uptime_ms",
    "target_fps",         "render_fps",       "video_kbps",
    "audio_kbps",         "data_kbps",        "outbound_kbps",
    "rtt_raw_ms",         "rtt_smoothed_ms",  "video_loss_pct",
    "video_rtp_packets",  "audio_rtp_packets", "width",
    "height",             "traversal",        "connection",
    "srtp",               "local_endpoint",   "remote_endpoint",
    "stats_age_ms",
};

void CheckPayloadShape(const nlohmann::json& payload,
                       const std::string& context) {
  for (const char* key : kPayloadKeys)
    Check(payload.contains(key),
          context + ": payload always has \"" + key + "\"");
  Check(payload["fps"].is_number_integer(),
        context + ": legacy fps is an integer");
  Check(payload["kbps"].is_number_integer(),
        context + ": legacy kbps is an integer");
  Check(payload["rtt_ms"].is_number_integer(),
        context + ": legacy rtt_ms is an integer");
}

void TestViewerStatsPayload() {
  const auto stats = BuildViewerStats(ConnectedObservation());
  const auto payload = crossdesk::viewer::ViewerStatsPayload(stats);
  CheckPayloadShape(payload, "payload(live)");
  CheckEq(payload.value("stats_version", 0), 2,
          "payload: stats_version 2");
  CheckEq(payload.value("fps", 0), 58, "payload: fps value");
  CheckEq(payload.value("kbps", 0), 8123, "payload: kbps value");
  CheckEq(payload.value("rtt_ms", 0), 18, "payload: rtt_ms value");
  Check(payload.value("connected", false), "payload: connected");
  CheckEq(payload.value("uptime_ms", 0), 65432, "payload: uptime_ms");
  CheckEq(payload.value("render_fps", 0), 57, "payload: render_fps");
  CheckEq(payload.value("target_fps", 0), 60, "payload: target_fps");
  CheckEq(payload.value("video_kbps", 0), 7900, "payload: video_kbps");
  CheckEq(payload.value("audio_kbps", 0), 96, "payload: audio_kbps");
  CheckEq(payload.value("outbound_kbps", 0), 34, "payload: outbound_kbps");
  // Doubles are rounded for stable, greppable output.
  Check(payload["rtt_raw_ms"].is_number_float() &&
            payload["rtt_raw_ms"].get<double>() == 18.4,
        "payload: rtt_raw_ms rounded to 0.1 ms");
  Check(payload["video_loss_pct"].get<double>() == 1.23,
        "payload: loss percent rounded to 0.01%");
  CheckEq(payload.value("video_rtp_packets", 0), 1234,
          "payload: video packet counter");
  CheckEq(payload.value("width", 0), 1920, "payload: width");
  CheckStr(payload.value("traversal", ""), "p2p", "payload: traversal");
  CheckStr(payload.value("connection", ""), "connected",
           "payload: connection");
  Check(payload["srtp"].get<bool>(), "payload: srtp");
  CheckStr(payload.value("local_endpoint", ""), "10.0.0.2:41234",
           "payload: local endpoint");
  CheckEq(payload.value("stats_age_ms", 0), 420, "payload: stats age");

  // A default (never connected) snapshot must not invent availability.
  const ViewerStats empty;
  const auto empty_payload = crossdesk::viewer::ViewerStatsPayload(empty);
  CheckPayloadShape(empty_payload, "payload(empty)");
  CheckEq(empty_payload.value("fps", -1), 0, "payload: empty fps 0");
  CheckEq(empty_payload.value("kbps", -1), 0, "payload: empty kbps 0");
  CheckEq(empty_payload.value("rtt_ms", -1), 0, "payload: empty rtt_ms 0");
  Check(empty_payload["uptime_ms"].is_null(),
        "payload: unavailable uptime is null");
  Check(empty_payload["video_kbps"].is_null(),
        "payload: unavailable video kbps is null");
  Check(empty_payload["rtt_raw_ms"].is_null(),
        "payload: unavailable rtt is null");
  Check(empty_payload["srtp"].is_null(),
        "payload: unknown srtp is null, never a guessed bool");
  Check(empty_payload["stats_age_ms"].is_null(),
        "payload: unavailable stats age is null");
  CheckEq(empty_payload.value("width", -1), 0, "payload: empty width 0");
  CheckStr(empty_payload.value("traversal", ""), "unknown",
           "payload: default traversal unknown");
  CheckStr(empty_payload.value("connection", ""), "closed",
           "payload: default connection closed");

  // The periodic log line is the same payload plus the peer identity.
  const auto log_payload =
      crossdesk::viewer::ViewerStatsLogPayload(stats, "C-123456789");
  CheckPayloadShape(log_payload, "payload(log)");
  CheckStr(log_payload.value("peer", ""), "C-123456789",
           "log payload: peer id");
  CheckEq(log_payload.value("kbps", 0), 8123,
          "log payload: same fields as the response");
}

}  // namespace

int main() {
  TestFpsFromFrames();
  TestKbpsFromBitsPerSecond();
  TestBuildViewerStats();
  TestViewerStatsPayload();
  if (g_failures != 0) {
    std::cerr << g_failures << " failure(s)\n";
    return 1;
  }
  std::cout << "all checks passed\n";
  return 0;
}
