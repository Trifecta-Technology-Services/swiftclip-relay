// SwiftClip Relay: shows what SwiftClip sent to OneDrive and sends text back.
// Everything is decrypted and encrypted here in the browser; OneDrive only
// stores ciphertext. Message text is only ever inserted with textContent.
import * as auth from './auth.js?v=5011ce1';
import { GraphError, SignInRequired, download, list, remove, upload } from './graph.js?v=5011ce1';
import { offerInstall, offerWindowReset, placeAppWindow, registerServiceWorker } from './install.js?v=5011ce1';
import {
  ClipboardExpiry, DragDepth, FocusDeferral, KEY_SAVED_AT, KEY_STORAGE, MAX_ATTACHMENTS, StayAwake, afterSend,
  attachProblemText, browserBrand, draggingFiles, droppedFiles, forgetStoredKey, isFramed, markerAction, mask,
  pausedNote, problemText, readItem, removeAll,
} from './page-logic.js?v=5011ce1';
import {
  FOLDERS, IMAGE_TYPES, MAX_ATTACHMENT_BYTES, MAX_IMAGE_BYTES, MAX_TEXT_BYTES, deriveKeys,
  makeFileName, parseFileName, parseKey, safeFileName, seal,
} from './relay-crypto.js?v=5011ce1';

const NOTIFY_STORAGE = 'swiftclip.notify';
const NOTIFY_DURATION = 10000;
const SEND_LIFETIME = 5 * 60 * 1000;
/**
 * How often the page looks for new items, in the background too: that's
 * when a notification matters. Checking less often there meant an item sent
 * a few seconds before the page was brought forward only notified then.
 */
const POLL_INTERVAL = 3000;
const SWEEP_INTERVAL = 60000;
/** A pause in the background this long is worth saying the browser made. */
const PAUSE_WORTH_NOTING = 30000;
/** How often the key entry view looks for a Sign Out Web Pages. */
const KEY_ENTRY_CHECK = 10000;

const $ = (id) => document.getElementById(id);
const views = ['setup', 'signed-out', 'key-entry', 'relay'];

let keys = null;
/** name → { file, expiresAt, message?, problem?, view?, imageURL? } */
const items = new Map();
const revealed = new Set();
/**
 * Items this page deleted from OneDrive. A poll that listed or read one just
 * before it went must not bring it back; a name is dropped once listings stop
 * showing it.
 */
const removedNames = new Set();
let pollTimer = null;
let lastPoll = 0;
let lastSweep = 0;
let resumeAt = 0;
let polling = false;
let statusError = null;
/** Set after the first listing, so items already waiting don't notify. */
let primed = false;
/** Held while the relay runs, so the browser leaves the page running in the background. */
const stayAwake = new StayAwake(navigator.locks);
/** When the browser last froze the page, until it resumes it. */
let frozenAt = 0;

function show(view) {
  for (const id of views) $(id).hidden = id !== view;
  const signedIn = auth.isSignedIn() && (view === 'relay' || view === 'key-entry');
  $('account').hidden = !signedIn;
  $('change-key').hidden = view !== 'relay';
  $('account-name').textContent = auth.account() || '';
  $('forget-key-row').hidden = view !== 'signed-out' || !storedKey();
  $('remote-sign-out').hidden = view !== 'signed-out' || !microsoftSignOutOffer;
}

let toastTimer = null;
/** Shows `text` briefly; give a longer `duration`, in milliseconds, to a message that takes longer to read. */
function toast(text, duration = 2600) {
  const element = $('message');
  element.textContent = text;
  element.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { element.hidden = true; }, duration);
}

// MARK: - Key

function storedKey() {
  return localStorage.getItem(KEY_STORAGE) || sessionStorage.getItem(KEY_STORAGE);
}

/** When the stored key was stored, 0 if that isn't known, or null with no key. */
function keySavedAt() {
  const storage = [localStorage, sessionStorage].find((candidate) => candidate.getItem(KEY_STORAGE));
  return storage ? Number(storage.getItem(KEY_SAVED_AT)) || 0 : null;
}

/**
 * Stops polling and takes down everything shown or typed for this key, so
 * nothing is left in the page, keeping the stored key.
 */
function stopRelay() {
  keys = null;
  clearTimeout(pollTimer);
  stayAwake.stop();
  $('paused-note').hidden = true;
  clearItems();
  $('items').replaceChildren();
  $('empty').hidden = false;
  primed = false;
  pendingCopy.cancel();
  arrivalNotification?.close();
  arrivalNotification = null;
  clearAttachments();
  $('send-text').value = '';
  $('send-password').checked = false;
}

function forgetKey() {
  forgetStoredKey([localStorage, sessionStorage]);
  stopRelay();
}

function deleteEntry(name) {
  const entry = items.get(name);
  if (!entry) return;
  if (entry.imageURL) URL.revokeObjectURL(entry.imageURL);
  items.delete(name);
}

function clearItems() {
  for (const name of [...items.keys()]) deleteEntry(name);
  revealed.clear();
  removedNames.clear();
}

/** Errors that stop a whole poll pass, rather than only the file being read. */
const isFatalReadError = (error) => error instanceof SignInRequired
  || (error instanceof GraphError && (error.status === 429 || error.status === 503));

async function useKey(text, remember) {
  const bytes = await parseKey(text);
  if (!bytes) return false;
  forgetKey();
  const storage = remember ? localStorage : sessionStorage;
  storage.setItem(KEY_STORAGE, text.trim().toUpperCase());
  storage.setItem(KEY_SAVED_AT, String(Date.now()));
  keys = await deriveKeys(bytes);
  return true;
}

// MARK: - Polling

function schedulePoll(delay) {
  clearTimeout(pollTimer);
  pollTimer = setTimeout(poll, delay);
}

async function poll() {
  if (polling || !keys) return;
  polling = true;
  const now = Date.now();
  // Change Key or Sign Out may replace or clear the key while this pass waits
  // on OneDrive: then its results belong to the old key and are dropped.
  const pollKeys = keys;
  const current = () => keys === pollKeys;
  try {
    if (now < resumeAt) return;
    const files = await list(FOLDERS.toBrowser);
    if (!current()) return;
    if (applyMarkers(files)) return;
    auth.touch();
    const listed = new Set(files.map((file) => file.name));
    for (const name of removedNames) if (!listed.has(name)) removedNames.delete(name);
    const present = new Set();
    const fresh = [];
    for (const file of files) {
      const name = parseFileName(file.name);
      if (!name) continue;
      if (name.expiresAt <= now) {
        // Whoever sees an expired item first deletes it.
        remove(file.id).catch(() => {});
        continue;
      }
      if (removedNames.has(file.name)) continue;
      present.add(file.name);
      if (!items.has(file.name)) {
        // A file that can't be read now is skipped, not allowed to stop the
        // pass: it's tried again next poll.
        const entry = await readItem(file, name.expiresAt, pollKeys, { download, isFatal: isFatalReadError });
        if (!current()) return;
        if (entry) fresh.push(entry);
      }
    }
    // Added only once the pass has read everything, so an error that stops it
    // leaves these to be read, and notified, next time. Not one deleted here
    // while the pass waited on OneDrive.
    const arrived = fresh.filter((entry) => !removedNames.has(entry.file.name));
    for (const entry of arrived) items.set(entry.file.name, entry);
    for (const name of [...items.keys()]) if (!present.has(name)) deleteEntry(name);
    if (primed) notifyArrival(arrived.filter((entry) => entry.message));
    primed = true;
    if (now - lastSweep > SWEEP_INTERVAL) {
      lastSweep = now;
      for (const file of await list(FOLDERS.fromBrowser)) {
        const name = parseFileName(file.name);
        if (name && name.expiresAt <= now) remove(file.id).catch(() => {});
      }
      if (!current()) return;
    }
    lastPoll = Date.now();
    statusError = null;
    render();
  } catch (error) {
    if (current()) handleError(error);
  } finally {
    polling = false;
    if (keys) schedulePoll(POLL_INTERVAL);
  }
}

function handleError(error) {
  if (error instanceof SignInRequired) {
    // Polling stops until the next sign-in; the key stays stored.
    stopRelay();
    show('signed-out');
    return;
  }
  if (error instanceof GraphError && error.retryAfter) resumeAt = Date.now() + error.retryAfter * 1000;
  statusError = error instanceof GraphError ? error.message : 'Can’t reach OneDrive. Retrying…';
  render();
}

// MARK: - Rendering

function timeLeft(expiresAt) {
  const seconds = Math.max(0, Math.round((expiresAt - Date.now()) / 1000));
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')} left`;
}

function button(label, onClick, primary = false) {
  const element = document.createElement('button');
  element.type = 'button';
  element.textContent = label;
  if (primary) element.className = 'primary';
  element.addEventListener('click', onClick);
  return element;
}

/**
 * Brings the list up to date. Each item's elements are built once, and again
 * only when how it shows changes (Show/Hide); otherwise only its countdown is
 * updated, so selection, focus and screen readers aren't disturbed every second.
 */
function render() {
  const list = $('items');
  const now = Date.now();
  const visible = [...items.values()].filter((entry) => entry.expiresAt > now).sort((a, b) => b.expiresAt - a.expiresAt);
  for (const entry of visible) {
    const viewKey = revealed.has(entry.file.name) ? 'revealed' : 'hidden';
    if (!entry.view || entry.view.key !== viewKey) entry.view = { key: viewKey, ...renderItem(entry) };
    const countdown = timeLeft(entry.expiresAt);
    if (entry.view.countdown.textContent !== countdown) entry.view.countdown.textContent = countdown;
  }
  const wanted = visible.map((entry) => entry.view.element);
  const shown = [...list.children];
  if (wanted.length !== shown.length || wanted.some((element, index) => element !== shown[index])) {
    list.replaceChildren(...wanted);
  }
  $('empty').hidden = visible.length > 0;
  $('clear-all').hidden = visible.length === 0;
  if (statusError) {
    $('status').textContent = statusError;
  } else if (lastPoll) {
    const seconds = Math.round((now - lastPoll) / 1000);
    $('status').textContent = seconds < 10 ? 'Up to date' : `Updated ${seconds}s ago`;
  }
}

/** Builds an item's elements: { element, countdown }. */
function renderItem(entry) {
  const li = document.createElement('li');
  li.className = 'item';
  const text = document.createElement('div');
  text.className = 'item-text';
  const meta = document.createElement('div');
  meta.className = 'item-meta';
  const actions = document.createElement('div');
  actions.className = 'item-actions';

  if (entry.message?.file) {
    const { message } = entry;
    const row = document.createElement('div');
    row.className = 'item-file';
    const icon = document.createElement('span');
    icon.className = 'file-icon';
    icon.setAttribute('aria-hidden', 'true');
    const name = document.createElement('span');
    name.className = 'name';
    name.textContent = message.file.name;
    row.append(icon, name);
    text.append(row);
    meta.textContent = [formatSize(message.file.bytes.length), message.from ? `from ${message.from}` : null]
      .filter(Boolean).join(' · ');
    actions.append(
      button('Download', () => downloadFile(message.file), true),
      button('Delete', () => deleteItem(entry)),
    );
  } else if (entry.message?.image) {
    const { message } = entry;
    const name = entry.file.name;
    const hidden = message.password && !revealed.has(name);
    if (hidden) {
      text.textContent = 'Hidden image';
    } else {
      const img = document.createElement('img');
      img.className = 'item-image';
      img.alt = `Image from ${message.from || 'SwiftClip'}`;
      img.src = imageURL(entry);
      text.append(img);
    }
    if (message.password) {
      li.classList.add('password');
      actions.append(button(hidden ? 'Show' : 'Hide', () => {
        if (revealed.has(name)) revealed.delete(name); else revealed.add(name);
        render();
      }));
    }
    meta.textContent = [`Image ${message.image.width} × ${message.image.height}`, message.from ? `from ${message.from}` : null]
      .filter(Boolean).join(' · ');
    actions.append(
      button('Copy', () => copyMessage(message), true),
      button('Delete', () => deleteItem(entry)),
    );
  } else if (entry.message) {
    const { message } = entry;
    const name = entry.file.name;
    if (message.password) {
      li.classList.add('password');
      text.textContent = revealed.has(name) ? message.text : mask(message.text, message.reveal);
      actions.append(button(revealed.has(name) ? 'Hide' : 'Show', () => {
        if (revealed.has(name)) revealed.delete(name); else revealed.add(name);
        render();
      }));
    } else {
      text.textContent = message.text;
    }
    meta.textContent = [message.password ? 'Password' : null, message.from ? `from ${message.from}` : null]
      .filter(Boolean).join(' · ');
    actions.append(
      button('Copy', () => copy(message.text, message.password), true),
      button('Delete', () => deleteItem(entry)),
    );
  } else {
    li.classList.add('unreadable');
    text.textContent = problemText(entry.problem);
    actions.append(button('Delete', () => deleteItem(entry)));
  }
  // The countdown changes every second; the rest of the line doesn't.
  const countdown = document.createElement('span');
  if (meta.textContent) meta.append(' · ');
  meta.append(countdown);
  li.append(text, actions, meta);
  return { element: li, countdown };
}

/**
 * Set when SwiftClip signed this page out: the signed-out view then offers to
 * end the browser's Microsoft session too, with the account's logout hint
 * (read before signing out forgot it).
 */
let microsoftSignOutOffer = null;

/**
 * Signs this page out and always forgets the relay key, kept or not. With
 * `microsoft`, then goes to Microsoft's sign-out page, which comes back here.
 */
function endSession({ microsoft = false, offerMicrosoft = false } = {}) {
  // Signed out from SwiftClip while asking: the question no longer applies.
  if ($('sign-out-dialog').open) $('sign-out-dialog').close();
  const hint = auth.logoutHint();
  auth.signOut();
  forgetKey();
  microsoftSignOutOffer = offerMicrosoft ? { hint } : null;
  show('signed-out');
  if (microsoft) leaveForMicrosoftSignOut(hint);
}

/**
 * Goes to Microsoft's sign-out page. Leaving ends the page's timer for a
 * copied password, so a pending one is cleared from the clipboard first,
 * while the click still lets the page write to it.
 */
async function leaveForMicrosoftSignOut(hint) {
  if (passwordExpiry.isPending) {
    await navigator.clipboard.writeText('').catch(() => {});
    passwordExpiry.cancel();
  }
  location.assign(auth.logoutURL(hint));
}

/** Asks whether to sign out of Microsoft too; Escape leaves everything as it is. */
function confirmSignOut() {
  const dialog = $('sign-out-dialog');
  if (dialog.open) return;
  dialog.returnValue = '';
  dialog.showModal();
}

/**
 * Acts on a "Sign Out Web Pages" marker in a ToBrowser listing. Returns true
 * when the page signed out or forgot its key.
 */
function applyMarkers(files) {
  switch (markerAction(files, auth.signedInAt(), keySavedAt())) {
    case 'signOut':
      endSession({ offerMicrosoft: true });
      return true;
    case 'forgetKey':
      forgetKey();
      show('key-entry');
      toast('SwiftClip signed out web pages after this key was stored. Enter the key again.');
      return true;
    default:
      return false;
  }
}

// MARK: - Notifications

/** The arrival notification on screen, closed when the relay stops. */
let arrivalNotification = null;

const notificationsSupported = () => 'Notification' in window && window.isSecureContext;

/** Notifications are a choice for this browser, kept in localStorage. */
function notificationsOn() {
  return notificationsSupported() && localStorage.getItem(NOTIFY_STORAGE) === 'on' && Notification.permission === 'granted';
}

async function setNotifications(on) {
  if (!on) {
    localStorage.removeItem(NOTIFY_STORAGE);
    return;
  }
  const permission = await Notification.requestPermission();
  if (permission === 'granted') {
    localStorage.setItem(NOTIFY_STORAGE, 'on');
  } else {
    $('notify').checked = false;
    toast('Notifications are blocked for this page. Allow them in your browser’s site settings.');
  }
}

/** Shows the newest arrival for 10 seconds. Clicking it copies the item. */
function notifyArrival(arrived) {
  if (!arrived.length || !notificationsOn()) return;
  const newest = arrived.reduce((a, b) => (b.message.sentAt || 0) > (a.message.sentAt || 0) ? b : a);
  const { message } = newest;
  const from = message.from || 'SwiftClip';
  const title = arrived.length === 1 ? `From ${from}` : `${arrived.length} items from ${from}`;
  const preview = message.file
    ? `${message.file.name} · ${formatSize(message.file.bytes.length)}`
    : message.image
      ? (message.password ? 'Hidden image' : `Image ${message.image.width} × ${message.image.height}`)
      : (message.password ? mask(message.text, message.reveal) : message.text.slice(0, 140));
  arrivalNotification?.close();
  const notification = new Notification(title, {
    body: `${preview}\n${message.file ? 'Click to download' : 'Click to copy'}`,
    tag: 'swiftclip-arrival',
    silent: true,
  });
  arrivalNotification = notification;
  const timer = setTimeout(() => notification.close(), NOTIFY_DURATION);
  notification.onclick = () => {
    clearTimeout(timer);
    notification.close();
    // Downloads don't need the page to have focus; copying does.
    if (message.file) downloadFile(message.file); else copyWhenFocused(() => copyMessage(message));
  };
}

/** Resolves true once this page has focus, or false after `timeout`. */
function waitForFocus(timeout) {
  if (document.hasFocus()) return Promise.resolve(true);
  return new Promise((resolve) => {
    const finish = () => {
      clearTimeout(timer);
      window.removeEventListener('focus', finish);
      resolve(document.hasFocus());
    };
    const timer = setTimeout(finish, timeout);
    window.addEventListener('focus', finish);
  });
}

const pendingCopy = new FocusDeferral(window, 60000);

/**
 * Copies after a notification click. Browsers only let a focused page write to
 * the clipboard, and the click arrives while the page is still in the
 * background: ask for focus and wait for it. If the system won't bring the
 * window forward (it may only flash it), copy as soon as the person clicks
 * into the page, within a minute.
 */
async function copyWhenFocused(copyIt) {
  window.focus();
  // A later click replaces any copy still waiting from an earlier one.
  pendingCopy.cancel();
  if (await waitForFocus(1500)) {
    copyIt();
    return;
  }
  pendingCopy.schedule(copyIt);
  toast('Click this page to copy it.');
}

// MARK: - Actions

/**
 * A copied password doesn't stay on the clipboard of a computer the owner
 * may not control. A password copied from SwiftClip on the Mac is cleared
 * after 90 seconds too.
 */
const passwordExpiry = new ClipboardExpiry(window, () => {
  if (!document.hasFocus()) return false;
  return navigator.clipboard.writeText('').then(() => true, () => false);
});

/** After a copy: a password is cleared later; anything else replaced it. */
function copied(isPassword) {
  if (isPassword) passwordExpiry.schedule(); else passwordExpiry.cancel();
}

async function copy(text, isPassword) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // Older or locked-down browsers: copy through a hidden text field.
    const field = document.createElement('textarea');
    field.value = text;
    field.setAttribute('readonly', '');
    field.style.position = 'fixed';
    field.style.opacity = '0';
    document.body.append(field);
    field.select();
    const copied = document.execCommand('copy');
    field.remove();
    if (!copied) {
      toast('Your browser blocked copying.');
      return;
    }
  }
  copied(isPassword);
  toast(isPassword ? 'Password copied. It’s cleared from the clipboard in 90 seconds.' : 'Copied');
}

/** Saves a received file through the browser's downloads. */
function downloadFile(file) {
  const url = URL.createObjectURL(new Blob([file.bytes], { type: file.type || 'application/octet-stream' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = safeFileName(file.name);
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
  toast(`Downloading ${safeFileName(file.name)}`);
}

function formatSize(bytes) {
  if (bytes < 1024) return bytes === 1 ? '1 byte' : `${bytes} bytes`;
  if (bytes < 1048576) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / 1048576).toFixed(1)} MB`;
}

/** Copies a received message: its image, or its text. */
function copyMessage(message) {
  if (message.image) copyImage(message.image, message.password); else copy(message.text, message.password);
}

/** A blob: URL for an item's image, made once and revoked when the item goes. */
function imageURL(entry) {
  entry.imageURL ??= URL.createObjectURL(new Blob([entry.message.image.bytes], { type: entry.message.image.type }));
  return entry.imageURL;
}

/** Browsers only put PNG images on the clipboard, so JPEGs are converted first. */
async function copyImage(image, isPassword) {
  try {
    const png = image.type === 'image/png'
      ? Promise.resolve(new Blob([image.bytes], { type: 'image/png' }))
      : encodeImage(new Blob([image.bytes], { type: image.type }), 'image/png');
    await navigator.clipboard.write([new ClipboardItem({ 'image/png': png })]);
    copied(isPassword);
    toast(isPassword ? 'Image copied. It’s cleared from the clipboard in 90 seconds.' : 'Image copied');
  } catch {
    toast('Your browser blocked copying the image.');
  }
}

/** Re-encodes an image blob, optionally scaled so its longer side is at most `maxSide`. */
async function encodeImage(blob, type, maxSide = Infinity, quality = 0.85) {
  const bitmap = await createImageBitmap(blob);
  const scale = Math.min(1, maxSide / Math.max(bitmap.width, bitmap.height));
  const canvas = document.createElement('canvas');
  canvas.width = Math.max(1, Math.round(bitmap.width * scale));
  canvas.height = Math.max(1, Math.round(bitmap.height * scale));
  const context = canvas.getContext('2d');
  if (type === 'image/jpeg') {
    // JPEG has no transparency: put transparent areas on white, as SwiftClip does.
    context.fillStyle = '#fff';
    context.fillRect(0, 0, canvas.width, canvas.height);
  }
  context.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  bitmap.close();
  return new Promise((resolve, reject) => {
    canvas.toBlob((result) => (result ? resolve(result) : reject(new Error('Couldn’t encode the image'))), type, quality);
  });
}

/**
 * A pasted or chosen image, ready to send: PNG or JPEG, at most 4 MB, scaled
 * down and re-encoded if needed. Returns { type, bytes, width, height }.
 */
async function prepareImage(blob) {
  let candidate = blob;
  if (!IMAGE_TYPES.includes(blob.type) || blob.size > MAX_IMAGE_BYTES) {
    candidate = null;
    for (const [type, maxSide] of [['image/png', Infinity], ['image/jpeg', 3000], ['image/jpeg', 2048], ['image/jpeg', 1600], ['image/jpeg', 1200]]) {
      const encoded = await encodeImage(blob, type, maxSide);
      if (encoded.size <= MAX_IMAGE_BYTES) {
        candidate = encoded;
        break;
      }
    }
    if (!candidate) throw new Error('That image is too large to send.');
  }
  const bitmap = await createImageBitmap(candidate);
  const prepared = { type: candidate.type, bytes: new Uint8Array(await candidate.arrayBuffer()), width: bitmap.width, height: bitmap.height };
  bitmap.close();
  return prepared;
}

// MARK: - Attaching

/**
 * What's attached to send, in the order it was added: { image } or { file },
 * each sent as its own item. An image shown here also gets a `previewURL`,
 * revoked when it's no longer attached, and each gets a `view` once shown.
 */
let attachments = [];
/** Bumped by Remove All, so files still being prepared then are dropped. */
let attachGeneration = 0;
/** Files are prepared one after another, so they're attached in the order given. */
let attachQueue = Promise.resolve();

/**
 * Prepares a chosen, pasted or dropped file to send: images as images,
 * anything else as a file. Returns { attachment } or { problem }.
 */
async function prepareAttachment(file) {
  if (file.type.startsWith('image/')) {
    try {
      return { attachment: { image: await prepareImage(file) } };
    } catch {
      return { problem: 'cantSend' };
    }
  }
  if (file.size > MAX_ATTACHMENT_BYTES) return { problem: 'tooLarge' };
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    return { attachment: { file: { name: safeFileName(file.name), type: file.type || 'application/octet-stream', bytes } } };
  } catch {
    return { problem: 'unreadable' };
  }
}

/**
 * Attaches chosen, pasted or dropped files after what's already attached, up
 * to MAX_ATTACHMENTS, then says what couldn't be. `folders` counts dropped
 * folders, which can't be sent.
 */
function attachFiles(files, folders = 0) {
  const generation = attachGeneration;
  attachQueue = attachQueue.then(async () => {
    const problems = Array.from({ length: folders }, () => ({ reason: 'folder' }));
    for (const file of files) {
      if (generation !== attachGeneration) return;
      if (attachments.length >= MAX_ATTACHMENTS) {
        problems.push({ reason: 'tooMany', name: file.name });
        continue;
      }
      const { attachment, problem } = await prepareAttachment(file);
      // Remove All was clicked, or the relay stopped, while it was prepared.
      if (generation !== attachGeneration) return;
      if (problem) problems.push({ reason: problem, name: file.name });
      else setAttachments([...attachments, attachment]);
    }
    const text = attachProblemText(problems);
    if (text) toast(text, 6000);
  }).catch(() => toast('Those files couldn’t be attached.'));
}

/** Replaces what's attached, releasing the previews of any that go. */
function setAttachments(next) {
  for (const attachment of attachments) {
    if (attachment.previewURL && !next.includes(attachment)) URL.revokeObjectURL(attachment.previewURL);
  }
  attachments = next;
  renderAttachments();
}

function clearAttachments() {
  attachGeneration += 1;
  setAttachments([]);
  $('attach-input').value = '';
}

/** Removes one attachment, keeping keyboard focus in the list. */
function removeAttachment(attachment) {
  const index = attachments.indexOf(attachment);
  const hadFocus = attachment.view?.element.contains(document.activeElement);
  setAttachments(attachments.filter((candidate) => candidate !== attachment));
  if (!hadFocus) return;
  const neighbour = attachments[index] ?? attachments[index - 1];
  (neighbour?.view?.remove ?? $('send-text')).focus();
}

/** What an attachment is, for its row and its Remove button. */
function describeAttachment(attachment) {
  if (attachment.file) return `${attachment.file.name} · ${formatSize(attachment.file.bytes.length)}`;
  const { image } = attachment;
  return `Image ${image.width} × ${image.height} · ${formatSize(image.bytes.length)}`;
}

/** Builds an attachment's row: { element, remove }. */
function attachmentRow(attachment) {
  const row = document.createElement('li');
  row.className = 'attachment';
  if (attachment.image) {
    const { image } = attachment;
    attachment.previewURL ??= URL.createObjectURL(new Blob([image.bytes], { type: image.type }));
    const preview = document.createElement('img');
    // The row's text says what it is.
    preview.alt = '';
    preview.src = attachment.previewURL;
    row.append(preview);
  } else {
    const icon = document.createElement('span');
    icon.className = 'file-icon';
    icon.setAttribute('aria-hidden', 'true');
    row.append(icon);
  }
  const info = document.createElement('span');
  info.className = 'attachment-info dim small';
  info.textContent = describeAttachment(attachment);
  const remove = button('Remove', () => removeAttachment(attachment));
  remove.className = 'link';
  remove.setAttribute('aria-label', `Remove ${attachment.file ? attachment.file.name : 'image'}`);
  row.append(info, remove);
  return { element: row, remove };
}

/**
 * Shows what's attached. Rows already shown stay where they are, so one
 * attached or removed doesn't take focus from another.
 */
function renderAttachments() {
  const list = $('attachments');
  const wanted = attachments.map((attachment) => {
    attachment.view ??= attachmentRow(attachment);
    return attachment.view.element;
  });
  for (const element of [...list.children]) if (!wanted.includes(element)) element.remove();
  wanted.forEach((element, index) => {
    if (list.children[index] !== element) list.insertBefore(element, list.children[index] ?? null);
  });
  list.hidden = attachments.length === 0;
  list.classList.toggle('several', attachments.length > 1);
  $('attachments-summary').hidden = attachments.length < 2;
  $('attachments-count').textContent = `${attachments.length} attached, each sent as its own item`;
  showPasswordOption();
}

/**
 * Password masks text and hides images. A file isn't a password, so the
 * option is hidden while only files are attached. Its tick is kept, not
 * cleared: if the files are removed, text typed next is still sent masked.
 */
function showPasswordOption() {
  $('password-option').hidden = attachments.length > 0 && attachments.every((attachment) => attachment.file);
}

/**
 * Files dropped anywhere on the page are attached, with an overlay while
 * they're dragged over it. Everywhere else the browser would open the file in
 * place of the page, so drops are always caught, and refused (no copy cursor)
 * when nothing can be sent. Text and links dragged in are left alone.
 */
function wireFileDrops() {
  const depth = new DragDepth();
  const canAttach = () => !$('relay').hidden;
  const showOverlay = (visible) => {
    $('drop-overlay').hidden = !visible;
  };
  document.addEventListener('dragenter', (event) => {
    if (!draggingFiles(event.dataTransfer)) return;
    event.preventDefault();
    if (depth.enter()) showOverlay(canAttach());
  });
  document.addEventListener('dragover', (event) => {
    if (!draggingFiles(event.dataTransfer)) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = canAttach() ? 'copy' : 'none';
  });
  document.addEventListener('dragleave', (event) => {
    if (!draggingFiles(event.dataTransfer)) return;
    if (depth.leave()) showOverlay(false);
  });
  document.addEventListener('drop', (event) => {
    if (!draggingFiles(event.dataTransfer)) return;
    event.preventDefault();
    depth.reset();
    showOverlay(false);
    if (!canAttach()) return;
    const { files, folders } = droppedFiles(event.dataTransfer);
    if (!files.length && !folders) {
      toast('That couldn’t be read.');
      return;
    }
    attachFiles(files, folders);
  });
}

async function deleteItem(entry) {
  try {
    await remove(entry.file.id);
    removedNames.add(entry.file.name);
    deleteEntry(entry.file.name);
    render();
  } catch (error) {
    handleError(error);
  }
}

let clearing = false;

/**
 * Deletes every item shown from OneDrive. Only the relay copies go: SwiftClip's
 * history on the Mac and iPhone isn't touched. Items that arrive meanwhile stay.
 */
async function clearAll() {
  const files = [...items.values()].map((entry) => entry.file);
  if (clearing || !files.length) return;
  clearing = true;
  $('clear-all').disabled = true;
  const clearKeys = keys;
  try {
    const { removed, errors } = await removeAll(files, remove);
    // Signed out, or the key changed, while it ran: the list is already gone.
    if (keys !== clearKeys) return;
    for (const name of removed) {
      removedNames.add(name);
      deleteEntry(name);
    }
    render();
    const signIn = errors.find((error) => error instanceof SignInRequired);
    if (signIn) {
      handleError(signIn);
    } else if (errors.length) {
      toast(errors.length === 1 ? 'One item couldn’t be deleted. Try again.' : `${errors.length} items couldn’t be deleted. Try again.`);
    } else {
      toast('Cleared from the relay');
    }
  } finally {
    clearing = false;
    $('clear-all').disabled = false;
  }
}

/** Set while a send is uploading: one at a time, so nothing goes twice. */
let sending = false;

/** What's in the send box now. */
function composer() {
  return { text: $('send-text').value, attachments: [...attachments], password: $('send-password').checked };
}

/** The message for an attachment, or for the text when there's none. A file is never a password. */
function messageFor(text, password, attachment = null) {
  if (attachment?.file) return { text: '', password: false, from: 'Web', sentAt: Date.now(), file: attachment.file };
  if (attachment?.image) return { text: '', password, from: 'Web', sentAt: Date.now(), image: attachment.image };
  return { text, password, from: 'Web', sentAt: Date.now() };
}

async function uploadMessage(message, sealKeys) {
  const name = makeFileName(Date.now() + SEND_LIFETIME);
  const sealed = await seal(message, sealKeys, name, FOLDERS.fromBrowser);
  await upload(FOLDERS.fromBrowser, name, sealed);
}

/** What a send says it sent: at least one attachment. */
function sentText(sent) {
  if (sent.length === 1) return sent[0].file ? `${sent[0].file.name} sent to SwiftClip` : 'Image sent to SwiftClip';
  if (sent.every((attachment) => attachment.file)) return `${sent.length} files sent to SwiftClip`;
  if (sent.every((attachment) => attachment.image)) return `${sent.length} images sent to SwiftClip`;
  return `${sent.length} items sent to SwiftClip`;
}

/** Sends what's in the send box: everything attached, or the text when nothing is. */
function sendComposer() {
  send({ text: $('send-text').value, password: $('send-password').checked, queued: [...attachments], fromComposer: true });
}

/**
 * Sends `queued` attachments one after another, each as its own item, or
 * `text` when there are none. Attachments from the send box that are removed
 * while earlier ones upload aren't sent; those that fail stay attached.
 */
async function send({ text = '', password = false, queued = [], fromComposer = false }) {
  if (sending) {
    // Ctrl+Enter, or a Paste and Send that read the clipboard while this one
    // started: say so, rather than drop it without a word.
    toast('Wait for the send in progress to finish, then try again.');
    return;
  }
  if (!queued.length && !text.trim()) return;
  if (!queued.length && new TextEncoder().encode(text).length > MAX_TEXT_BYTES) {
    toast('That’s too long to send.');
    return;
  }
  sending = true;
  const before = composer();
  const sendKeys = keys;
  const sendButtons = [$('send-button'), $('paste-send')];
  for (const control of sendButtons) control.disabled = true;
  const uploaded = [];
  let failure = null;
  try {
    if (!queued.length) await uploadMessage(messageFor(text, password), sendKeys);
    for (const [index, attachment] of queued.entries()) {
      if (keys !== sendKeys || (fromComposer && !attachments.includes(attachment))) continue;
      if (queued.length > 1) $('send-button').textContent = `Sending ${index + 1} of ${queued.length}…`;
      await uploadMessage(messageFor('', password, attachment), sendKeys);
      uploaded.push(attachment);
    }
  } catch (error) {
    failure = error;
  } finally {
    sending = false;
    $('send-button').textContent = 'Send';
    for (const control of sendButtons) control.disabled = false;
  }
  // Signed out, or the key changed, while it ran: the send box is already cleared.
  if (keys !== sendKeys) return;
  // Keep anything typed or attached while it uploaded, and anything that didn't go.
  const sent = { text: queued.length ? undefined : text, password, attachments: uploaded, failed: Boolean(failure) };
  const clear = afterSend(sent, before, composer());
  setAttachments(clear.attachments);
  if (clear.clearsText) $('send-text').value = '';
  if (clear.clearsPassword) $('send-password').checked = false;
  if (failure) {
    handleError(failure);
    if (failure instanceof SignInRequired) toast('Sign in again to send.');
    else if (uploaded.length) toast(`${sentText(uploaded)}. The rest couldn’t be sent and are still attached: try again.`, 6000);
    else toast('Couldn’t send. Try again.');
  } else if (!queued.length) {
    toast('Sent to SwiftClip');
  } else if (uploaded.length) {
    toast(sentText(uploaded));
  }
}

// MARK: - Start

/**
 * Without a key the page doesn't poll, so a "Sign Out Web Pages" sent from
 * SwiftClip is looked for here too: a sign-in kept for 10 days without a kept
 * key must still end, and a stored key from before it must be forgotten.
 * Returns true when the page signed out or forgot its key. A check that can't
 * reach OneDrive is skipped; it's tried again a few seconds later.
 */
let checkingSession = false;
let lastSessionCheck = 0;
async function checkSessionEnded() {
  if (checkingSession || !auth.isSignedIn()) return false;
  checkingSession = true;
  lastSessionCheck = Date.now();
  try {
    return applyMarkers(await list(FOLDERS.toBrowser));
  } catch (error) {
    if (!(error instanceof SignInRequired)) return false;
    stopRelay();
    show('signed-out');
    return true;
  } finally {
    checkingSession = false;
  }
}

async function startRelay() {
  if (storedKey() && !keys) {
    // A stored key isn't used until it's known no Sign Out Web Pages has
    // retired it. One that can't reach OneDrive leaves that to the first poll.
    if (await checkSessionEnded()) return;
    const bytes = await parseKey(storedKey() ?? '');
    if (bytes) keys = await deriveKeys(bytes); else forgetKey();
  }
  if (!keys) {
    show('key-entry');
    $('key-input').focus();
    checkSessionEnded();
    return;
  }
  show('relay');
  stayAwake.start();
  $('notify-option').hidden = !notificationsSupported();
  $('notify').checked = notificationsOn();
  primed = false;
  // Left from before a key change or sign-out: the next poll says how things are.
  statusError = null;
  render();
  poll();
}

function wireEvents() {
  $('sign-in').addEventListener('click', () => auth.signIn({ remember: $('stay-signed-in').checked }));
  $('sign-out').addEventListener('click', confirmSignOut);
  for (const choice of ['sign-out-microsoft', 'sign-out-page']) {
    $(choice).addEventListener('click', (event) => $('sign-out-dialog').close(event.currentTarget.value));
  }
  $('sign-out-dialog').addEventListener('close', () => {
    const choice = $('sign-out-dialog').returnValue;
    if (choice === 'microsoft' || choice === 'page') endSession({ microsoft: choice === 'microsoft' });
  });
  $('microsoft-sign-out').addEventListener('click', () => {
    const hint = microsoftSignOutOffer?.hint ?? null;
    microsoftSignOutOffer = null;
    leaveForMicrosoftSignOut(hint);
  });
  $('forget-key').addEventListener('click', () => {
    forgetKey();
    show('signed-out');
    toast('The relay key was removed from this browser.');
  });
  $('notify').addEventListener('change', (event) => setNotifications(event.target.checked));
  $('send-text').addEventListener('paste', (event) => {
    const files = Array.from(event.clipboardData?.files ?? []);
    if (!files.length) return;
    event.preventDefault();
    attachFiles(files);
  });
  wireFileDrops();
  $('attach-files').addEventListener('click', () => $('attach-input').click());
  $('attach-input').addEventListener('change', (event) => {
    const files = Array.from(event.target.files ?? []);
    // Emptied, so choosing the same files again still attaches them.
    event.target.value = '';
    if (files.length) attachFiles(files);
  });
  $('remove-all').addEventListener('click', () => {
    clearAttachments();
    $('send-text').focus();
  });
  $('clear-all').addEventListener('click', clearAll);
  $('change-key').addEventListener('click', () => {
    forgetKey();
    $('key-input').value = '';
    show('key-entry');
    $('key-input').focus();
  });
  $('key-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const ok = await useKey($('key-input').value, $('remember-key').checked);
    $('key-error').hidden = ok;
    if (!ok) {
      $('key-error').textContent = 'That isn’t a valid key. Check for typos.';
      return;
    }
    $('key-input').value = '';
    startRelay();
  });
  $('send-form').addEventListener('submit', (event) => {
    event.preventDefault();
    sendComposer();
  });
  $('send-text').addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      sendComposer();
    }
  });
  // Sends only what's on the clipboard: what's attached stays for Send.
  $('paste-send').addEventListener('click', async () => {
    if (sending) return;
    try {
      if (navigator.clipboard.read) {
        for (const item of await navigator.clipboard.read()) {
          const type = item.types.find((candidate) => candidate.startsWith('image/'));
          if (type) {
            let image;
            try {
              image = await prepareImage(await item.getType(type));
            } catch (error) {
              toast(error.message || 'That image can’t be sent.');
              return;
            }
            send({ password: $('send-password').checked, queued: [{ image }] });
            return;
          }
        }
      }
      const text = await navigator.clipboard.readText();
      if (!text) {
        toast('The clipboard is empty.');
        return;
      }
      send({ text, password: $('send-password').checked });
    } catch {
      toast('Your browser blocked reading the clipboard. Paste into the box with Ctrl+V.');
    }
  });
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState !== 'visible') return;
    if (keys) poll(); else if (!$('key-entry').hidden) checkSessionEnded();
  });
  // Edge's sleeping tabs and Chromium's freezing stop a background page's
  // scripts, firing freeze first and resume once it runs again. The page holds
  // a lock against that (see StayAwake); if it's frozen anyway, it catches up
  // and says how to keep the browser from doing it.
  document.addEventListener('freeze', () => { frozenAt = Date.now(); });
  document.addEventListener('resume', () => {
    const paused = frozenAt ? Date.now() - frozenAt : 0;
    frozenAt = 0;
    if (!keys) return;
    poll();
    if (paused >= PAUSE_WORTH_NOTING) {
      $('paused-note-text').textContent = pausedNote(browserBrand(navigator), paused, location.host);
      $('paused-note').hidden = false;
    }
  });
  $('paused-note-ok').addEventListener('click', () => { $('paused-note').hidden = true; });
  // Countdowns, and a page waiting for its key still signs out when told to.
  setInterval(() => {
    if (!$('relay').hidden) render();
    else if (!$('key-entry').hidden && Date.now() - lastSessionCheck > KEY_ENTRY_CHECK) checkSessionEnded();
  }, 1000);
}

async function main() {
  // Inside another site's frame the page could be clickjacked into copying or
  // sending. A meta CSP can't forbid framing and GitHub Pages can't send the
  // header, so the page refuses to run before it reads anything stored.
  if (isFramed(window)) {
    document.body.replaceChildren();
    return;
  }
  placeAppWindow();
  registerServiceWorker();
  offerInstall($('install-app'));
  offerWindowReset($('reset-window'), (text) => toast(text, 6000));
  wireEvents();
  if (!auth.isConfigured()) {
    show('setup');
    return;
  }
  try {
    await auth.handleRedirect();
  } catch (error) {
    toast(error.message);
  }
  if (!auth.isSignedIn()) {
    show('signed-out');
    return;
  }
  startRelay();
}

main();
