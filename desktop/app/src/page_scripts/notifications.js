// Stands in for the web's Notification API, which Alloy-style pages lack.
// Delivery and the permission itself live in the app: what is said here about
// either is only a page's own view, and the app checks both again.
(() => {
  try {
    const PREFIX = 'gpui-cef:message:orbit-notify:';
    const STORED = 'orbit:notification-permission';
    const MAX_SHOWN = 100;
    const debug = console.debug.bind(console);
    const stringify = JSON.stringify;
    const post = message => debug(PREFIX + stringify(message));

    // A frame of the page's own origin shares the page's notifications, and a
    // frame of another origin gets none, as in Chrome: replies from the app
    // only reach the main frame.
    const inTop = window === window.top;
    let parentApi = null;
    if (!inTop) {
      try {
        parentApi = window.top.Notification ? window.top : null;
      } catch {}
    }
    if (parentApi) {
      window.Notification = parentApi.Notification;
      const own = window.ServiceWorkerRegistration?.prototype;
      const shared = parentApi.ServiceWorkerRegistration?.prototype;
      if (own && shared) {
        own.showNotification = shared.showNotification;
        own.getNotifications = shared.getNotifications;
      }
      return;
    }

    // Pages read `permission` as they load, before any reply can arrive, so
    // the last answer is kept in the page's own storage for the next load.
    let permission = 'default';
    if (!inTop) {
      permission = 'denied';
    } else {
      try {
        // Under the name it had while the browser was Bark, until it is set again.
        const stored =
          localStorage.getItem(STORED) ?? localStorage.getItem('bark:notification-permission');
        if (stored === 'granted' || stored === 'denied') permission = stored;
      } catch {}
    }

    let token = null;
    let opened;
    const ready = new Promise(resolve => {
      opened = resolve;
      if (!inTop) resolve();
    });
    const send = message => post({ __proto__: null, ...message, token });
    const waiting = [];
    const shown = new Map();
    const fromWorker = new WeakSet();
    let nextId = 0;
    const idPrefix = 'n' + Math.random().toString(36).slice(2, 10) + '-';

    const setPermission = value => {
      permission = value;
      try {
        localStorage.removeItem('bark:notification-permission');
        if (value === 'default') localStorage.removeItem(STORED);
        else localStorage.setItem(STORED, value);
      } catch {}
      if (value !== 'default') for (const resolve of waiting.splice(0)) resolve(value);
    };

    class Notification extends EventTarget {
      #id = idPrefix + nextId++;
      #options;
      #title;
      #closed = false;
      #handlers = {};

      constructor(title, options = {}) {
        super();
        if (arguments.length === 0) {
          throw new TypeError("Failed to construct 'Notification': 1 argument required.");
        }
        this.#title = String(title);
        this.#options = options === null ? {} : Object(options);
        for (const type of ['click', 'close', 'error', 'show']) {
          this.addEventListener(type, event => {
            const handler = this.#handlers[type];
            if (typeof handler === 'function') handler.call(this, event);
          });
        }
        ready.then(() => this.#present());
      }

      static get permission() {
        return permission;
      }

      static get maxActions() {
        return 0;
      }

      static requestPermission(callback) {
        // After the app's first reply: until then `permission` is only what
        // the last load stored, which may have been forgotten since.
        const answer = new Promise(resolve => {
          ready.then(() => {
            if (permission !== 'default') return resolve(permission);
            waiting.push(resolve);
            send({ kind: 'ask' });
          });
        });
        if (typeof callback === 'function') answer.then(callback);
        return answer;
      }

      #fire(type) {
        this.dispatchEvent(new Event(type, { cancelable: type === 'click' }));
      }

      #present() {
        if (this.#closed) return;
        if (permission !== 'granted') return this.#fire('error');
        if (this.tag) {
          for (const [id, other] of shown) {
            if (other.tag === this.tag) {
              shown.delete(id);
              other.#fire('close');
            }
          }
        }
        shown.set(this.#id, this);
        if (shown.size > MAX_SHOWN) shown.delete(shown.keys().next().value);
        send({
          kind: 'show',
          id: this.#id,
          title: this.title,
          body: this.body,
          tag: this.tag,
          silent: this.silent === true,
        });
      }

      // What the app reports about a notification it was given.
      static receive(id, event) {
        const notification = shown.get(id);
        if (!notification) return;
        if (event === 'shown') return notification.#fire('show');
        shown.delete(id);
        if (event === 'failed') return notification.#fire('error');
        if (event === 'clicked') notification.#fire('click');
        notification.#fire('close');
      }

      close() {
        if (this.#closed) return;
        this.#closed = true;
        if (!shown.delete(this.#id)) return;
        send({ kind: 'close', id: this.#id });
        setTimeout(() => this.#fire('close'));
      }

      get title() { return this.#title; }
      get body() { return String(this.#options.body ?? ''); }
      get tag() { return String(this.#options.tag ?? ''); }
      get icon() { return String(this.#options.icon ?? ''); }
      get badge() { return String(this.#options.badge ?? ''); }
      get image() { return String(this.#options.image ?? ''); }
      get dir() { return String(this.#options.dir ?? 'auto'); }
      get lang() { return String(this.#options.lang ?? ''); }
      get data() { return this.#options.data ?? null; }
      get silent() { return this.#options.silent ?? null; }
      get renotify() { return Boolean(this.#options.renotify); }
      get requireInteraction() { return Boolean(this.#options.requireInteraction); }
      get timestamp() { return Number(this.#options.timestamp ?? Date.now()); }
      get vibrate() { return Array.from(this.#options.vibrate ?? []); }
      get actions() { return []; }

      get onclick() { return this.#handlers.click ?? null; }
      set onclick(value) { this.#handlers.click = value; }
      get onclose() { return this.#handlers.close ?? null; }
      set onclose(value) { this.#handlers.close = value; }
      get onerror() { return this.#handlers.error ?? null; }
      set onerror(value) { this.#handlers.error = value; }
      get onshow() { return this.#handlers.show ?? null; }
      set onshow(value) { this.#handlers.show = value; }
    }

    const receive = Notification.receive;
    delete Notification.receive;
    Object.defineProperty(window, 'Notification', {
      value: Notification,
      writable: true,
      configurable: true,
    });

    // A service worker is out of reach of page scripts, so only calls made
    // from the page itself land here, and `notificationclick` never fires.
    const registration = window.ServiceWorkerRegistration?.prototype;
    if (registration) {
      registration.showNotification = function showNotification(title, options) {
        if (arguments.length === 0) {
          return Promise.reject(new TypeError('1 argument required.'));
        }
        if (permission !== 'granted') {
          return Promise.reject(
            new TypeError('No notification permission has been granted for this origin.'),
          );
        }
        return new Promise((resolve, reject) => {
          const notification = new Notification(title, options);
          fromWorker.add(notification);
          notification.addEventListener('show', () => resolve());
          notification.addEventListener('error', () => {
            reject(new TypeError('The notification could not be shown.'));
          });
        });
      };
      registration.getNotifications = function getNotifications(filter) {
        const tag = filter?.tag;
        return Promise.resolve(
          [...shown.values()].filter(
            notification =>
              fromWorker.has(notification) && (tag === undefined || notification.tag === tag),
          ),
        );
      };
    }

    if (!inTop) return;

    const permissions = window.Permissions?.prototype;
    const query = permissions?.query;
    if (query) {
      permissions.query = function (descriptor) {
        return Reflect.apply(query, this, [descriptor]).then(status => {
          if (descriptor?.name === 'notifications') {
            Object.defineProperty(status, 'state', {
              get: () => (permission === 'default' ? 'prompt' : permission),
            });
          }
          return status;
        });
      };
    }

    Object.defineProperty(window, '__orbitNotifications', {
      value: reply => {
        if (typeof reply.token === 'string') {
          // Anything in the page can bring on a reply, and `ready` tells the
          // app this document is new, so it is only said once.
          const first = token === null;
          token = reply.token;
          if (first) send({ kind: 'ready' });
        }
        if (typeof reply.permission === 'string') {
          setPermission(reply.permission);
          opened();
        }
        if (reply.event) receive(String(reply.id), reply.event);
      },
    });
    post({ kind: 'hello' });
  } catch {}
})();
