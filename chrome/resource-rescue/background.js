/* Event-driven tab-title snapshots only. No polling, storage, URLs or tab PID guesses. */
import {collectTabTitles} from './model.js';

let pending, revision = 0;
function scheduleSnapshot() {
  const current = ++revision;
  clearTimeout(pending);
  pending=setTimeout(async () => {
    try {
      const tabs=await chrome.tabs.query({});
      const packet=await collectTabTitles(chrome,tabs,crypto.randomUUID());
      if (current !== revision) return;
      await chrome.runtime.sendNativeMessage(
        'com.gernalix.fsm_resource_rescue',
        packet
      );
    } catch (_) {
      // Missing native host is an allowed degraded mode. Never log tab titles.
    }
  },1000);
}
chrome.runtime.onStartup.addListener(scheduleSnapshot);
chrome.runtime.onInstalled.addListener(scheduleSnapshot);
chrome.tabs.onCreated.addListener(scheduleSnapshot);
chrome.tabs.onUpdated.addListener(scheduleSnapshot);
chrome.tabs.onRemoved.addListener(scheduleSnapshot);
chrome.tabs.onActivated.addListener(scheduleSnapshot);
chrome.tabs.onReplaced.addListener(scheduleSnapshot);
chrome.tabs.onAttached.addListener(scheduleSnapshot);
chrome.tabs.onDetached.addListener(scheduleSnapshot);

chrome.permissions.onAdded.addListener(scheduleSnapshot);
chrome.permissions.onRemoved.addListener(scheduleSnapshot);
chrome.runtime.onMessage.addListener(message => {
  if (message === 'refresh-tab-snapshot') scheduleSnapshot();
});

// Also prime the snapshot when the extension is reloaded.
scheduleSnapshot();
