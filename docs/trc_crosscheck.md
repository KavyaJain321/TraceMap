# Cross-check against DuckDuckGo's Tracker Radar Collector (TRC)

Date: 6 Dec 2026. Purpose: check that TraceMap's in-page instrumentation (`tracemap/crawl/instrument.js`)
sees the same browser API calls as an independent, widely used research crawler.

## Method

- Tool: DuckDuckGo `tracker-radar-collector`, commit `fa45ed0` (19 Nov 2026), Apache-2.0. Run with the
  locally installed Chrome; no code from it is copied into TraceMap.
- Site: our local test shop (`testbed/`, `http://shop.localhost:8765/`), which has scripted trackers
  that fingerprint, read cookies and leak form values. No real website was used.
- Dynamic check: TRC's `apis` collector recorded which APIs each script called; we compared that
  with the API calls TraceMap logged on the same pages.
- Static check: every API in TRC's breakpoint list (137 entries) was matched by name against the hooks
  in `instrument.js`. This is a rough name match, not proof that each hook behaves identically.

## Results

| Check | Result |
|---|---|
| Dynamic: APIs TRC saw on the test shop | 10 (cookie get/set, canvas `toDataURL`, `hardwareConcurrency`, `language`, `platform`, `userAgent`, `OfflineAudioContext`, `colorDepth`, `screen.width`) |
| …of those also seen by TraceMap | **10 of 10** |
| Extra calls TraceMap saw that TRC does not hook | 7 (`fillText`, `getContext`, `createOscillator`, `createDynamicsCompressor`, `addEventListener`, `Storage.getItem/setItem`) |
| Static name match, before this check | 86 of 137 |
| Static name match, after adding hooks | **114 of 137** |

Hooks added after the check: Navigator `appName`, `appCodeName`, `vendorSub`, `onLine`,
`mediaCapabilities`, `presentation`, `webkitPersistentStorage`, `webkitTemporaryStorage`;
`NavigatorUAData.brands`; `Screen.availLeft/availTop`; `Performance.memory`; `indexedDB`;
`openDatabase`; `CookieStore.get/getAll`; `RTCPeerConnectionIceEvent.candidate`;
`MediaSource.isTypeSupported`; `Notification.permission`; keyboard `key/code/keyCode`
(new flag `reads_keys`); device orientation/motion and `Sensor.start` (new flag `motion_sensors`).

Left out on purpose (23): window size/position getters (`innerWidth`, `screenX`, …), `localStorage`/
`sessionStorage` getters (we hook `getItem/setItem` instead), touch/wheel event fields, CSS
`setProperty`, `Animation` timing, `URL.createObjectURL`, `BarProp.visible` and
`PerformanceTiming.navigationStart`. Every page reads these all the time, so they add noise
without helping to tell trackers apart.

## Limitations

The test shop exercises only a small set of APIs, so the dynamic check is a sanity check, not a
coverage measurement. A real-site comparison (same sites crawled by both tools) is planned for the
main study once the crawl corpus is fixed.
