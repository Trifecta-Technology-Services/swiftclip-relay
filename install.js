// Lets Edge and Chrome install the relay page as an app, in its own window
// with its own icon. The manifest (manifest.webmanifest) describes the app,
// and the service worker (sw.js) lets it open without a connection.

/** The installed app's first window, in CSS pixels: the page's column with room around it, and for a few items. */
export const APP_WINDOW = { width: 960, height: 880 };
const PLACED = 'swiftclip.appWindowPlaced';
const STANDALONE = '(display-mode: standalone)';

/** The longest wait for the window to take its new size before it's moved. */
const RESIZE_WAIT = 500;

/** What Reset Window says when the window stays maximized. */
export const MAXIMIZED_NOTE = 'A maximized window can’t be moved. Double-click its title bar to restore it, then choose Reset Window.';

/**
 * Whether the window is `width` by `height`, give or take the pixel that
 * display scaling can round it by.
 */
const sizedTo = (win, width, height) =>
  Math.abs(win.outerWidth - width) <= 1 && Math.abs(win.outerHeight - height) <= 1;

/**
 * Resolves once a resize leaves the window `width` by `height`, or after `ms`
 * without one. A resize to any other size, such as one still on its way from
 * restoring the window just before, doesn't count.
 */
function resizedTo(win, width, height, ms) {
  return new Promise((resolve) => {
    const done = () => {
      clearTimeout(timer);
      win.removeEventListener('resize', check);
      resolve();
    };
    const check = () => { if (sizedTo(win, width, height)) done(); };
    const timer = setTimeout(done, ms);
    win.addEventListener('resize', check);
  });
}

/**
 * Sizes the window to ``APP_WINDOW`` (at most 90% of its screen) and centres
 * it on that screen. Edge and Chrome let an app window, though not a browser
 * tab, resize and move itself. The window is moved only once it has its new
 * size: since Chrome 151 each call starts from the window's bounds as the
 * browser last saw them, so a move straight after the resize could bring
 * back the old size. Resolves to false if the browser refused.
 */
async function centreWindow(win) {
  const screen = win.screen;
  const width = Math.min(APP_WINDOW.width, Math.round(screen.availWidth * 0.9));
  const height = Math.min(APP_WINDOW.height, Math.round(screen.availHeight * 0.9));
  try {
    if (!sizedTo(win, width, height)) {
      const resized = resizedTo(win, width, height, RESIZE_WAIT);
      win.resizeTo(width, height);
      await resized;
    }
    win.moveTo(
      (screen.availLeft ?? 0) + Math.round((screen.availWidth - width) / 2),
      (screen.availTop ?? 0) + Math.round((screen.availHeight - height) / 2),
    );
  } catch {
    return false;
  }
  return true;
}

/**
 * Whether the window fills its screen. Windows keeps a maximized window that
 * way, whatever the page asks, and a page can't restore it; on a Mac, a
 * zoomed window takes the new size.
 */
const fillsScreen = (win) =>
  win.outerWidth >= win.screen.availWidth - 4 && win.outerHeight >= win.screen.availHeight - 4;

/**
 * The first time the installed app opens, sizes and centres its window (see
 * ``centreWindow``). Afterwards Edge and Chrome remember wherever the person
 * puts it, so this happens once. Resolves to whether it placed the window.
 */
export async function placeAppWindow(win = window, storage = win.localStorage) {
  if (!win.matchMedia?.(STANDALONE).matches) return false;
  try {
    if (storage.getItem(PLACED)) return false;
    storage.setItem(PLACED, '1');
  } catch {
    // Without storage it would be placed on every launch, undoing the person's own size.
    return false;
  }
  return centreWindow(win);
}

/**
 * Whether the page is the installed app on a computer: the one kind of
 * window it can size and move. A browser tab can't, and on a phone the app
 * fills the screen. Edge and Chrome, the browsers that install the page, say
 * which kind of device they're on; elsewhere this is false.
 */
export function canResetWindow(win = window) {
  return Boolean(win.matchMedia?.(STANDALONE).matches) && win.navigator?.userAgentData?.mobile === false;
}

/**
 * Gives the installed app's window the size it first opened at, centred on
 * the screen it's on now. Resolves to 'done'; 'maximized' if the window stayed
 * filling the screen; or 'unavailable' where the page can't move its window.
 */
export async function resetAppWindow(win = window) {
  if (!canResetWindow(win) || !(await centreWindow(win))) return 'unavailable';
  return fillsScreen(win) ? 'maximized' : 'done';
}

/**
 * Shows `button` only where ``canResetWindow`` is true, following the window
 * as it changes (full screen, or the app's menu moving the page into a
 * browser tab), and resets the window when clicked, passing `tell` a note if
 * the window is maximized.
 */
export function offerWindowReset(button, tell, win = window) {
  const update = () => { button.hidden = !canResetWindow(win); };
  update();
  win.matchMedia?.(STANDALONE).addEventListener?.('change', update);
  button.addEventListener('click', async () => {
    if (await resetAppWindow(win) === 'maximized') tell(MAXIMIZED_NOTE);
  });
}

/** Registers sw.js. Without it the page works as before; the app just can't open offline. */
export function registerServiceWorker() {
  if (!('serviceWorker' in navigator)) return;
  navigator.serviceWorker.register('sw.js').catch(() => {});
}

/**
 * Shows `button` while the browser offers to install the page, and asks it to
 * install the page when clicked. Only Edge and Chrome offer, and never once
 * the page is installed; the install icon in their address bar stays too.
 */
export function offerInstall(button) {
  let offer = null;
  window.addEventListener('beforeinstallprompt', (event) => {
    event.preventDefault();
    offer = event;
    button.hidden = false;
  });
  button.addEventListener('click', () => {
    // Each offer can be used once; if it's turned down, the browser makes a new one later.
    offer?.prompt().catch(() => {});
    offer = null;
    button.hidden = true;
  });
  window.addEventListener('appinstalled', () => {
    offer = null;
    button.hidden = true;
  });
}
