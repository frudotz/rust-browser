// Gives getDisplayMedia a choice of what to share. CEF has no picker and always
// hands over the main display, but its getUserMedia honors a source id, so the
// app asks the user in a picker of its own and the page goes through that. If
// any of this fails, the original getDisplayMedia is still there.
//
// The tracks are kept an eye on either way, for the Stop Sharing control in the
// sidebar, which asks here first when told to stop. Whether anything is still
// being captured is the engine's to say, never this script's: the page can
// reach around it.
(() => {
  try {
    const PREFIX = 'gpui-cef:message:orbit-share:';
    // How long the app gets to say it heard. Past this it is not listening,
    // while the user may take as long as they like in the picker.
    const REPLY_TIMEOUT = 3000;
    // Without limits of its own a desktop source runs at 5 frames a second.
    const MAX_FRAME_RATE = 30;
    const MAX_WIDTH = 3840;
    const MAX_HEIGHT = 2160;

    // Replies only reach the main frame, so frames keep the original.
    const devices = window.MediaDevices?.prototype;
    if (window !== window.top || !devices?.getDisplayMedia) return;

    // Everything the script calls is taken now, before the page has run. The
    // page could replace any of these later, and step in between the script
    // and the source it asks for: the app lets that one request through
    // without asking, so its source must be the one the user picked.
    const originalDisplayMedia = devices.getDisplayMedia;
    const userMedia = devices.getUserMedia;
    const apply = Reflect.apply;
    const create = Object.create;
    const defineProperty = Object.defineProperty;
    const NativePromise = Promise;
    const then = Promise.prototype.then;
    const later = setTimeout;
    const cancel = clearTimeout;
    const debug = console.debug.bind(console);
    const stringify = JSON.stringify;
    const activation = navigator.userActivation;
    const isActive = Object.getOwnPropertyDescriptor(
      window.UserActivation?.prototype ?? {},
      'isActive',
    )?.get;
    // Messages and constraints have no prototype, so nothing the page puts on
    // Object.prototype (a toJSON, a getter for a constraint the script leaves
    // out) runs while they are read.
    const post = message => debug(PREFIX + stringify(message));

    let token = null;
    // Replies waited on, by request id.
    const asked = create(null);
    const live = new Set();
    const stops = new WeakMap();
    let nextRequest = 0;

    const send = message => post({ __proto__: null, ...message, token });
    const refused = () => new DOMException('Permission denied', 'NotAllowedError');

    // Sends `message`, and calls `reply` with the app's next reply about it,
    // or null if nothing comes in time. Callbacks rather than promises: a
    // page can reach into how a promise hands on its value.
    const ask = (id, message, reply) => {
      const timer = later(() => {
        delete asked[id];
        reply(null);
      }, REPLY_TIMEOUT);
      asked[id] = answer => {
        cancel(timer);
        delete asked[id];
        reply(answer);
      };
      send(message);
    };

    // Calls `reply` with the app's next reply, however long that takes.
    const answer = (id, reply) => {
      asked[id] = answer => {
        delete asked[id];
        reply(answer);
      };
    };

    const limit = (value, fallback) => {
      if (typeof value === 'number') return value;
      const named = value?.max ?? value?.exact ?? value?.ideal;
      return typeof named === 'number' ? named : fallback;
    };

    // Reads what the page asked for once, before anything is armed: reading
    // can run the page's own code.
    const sourceConstraints = (source, constraints) => {
      const video = typeof constraints?.video === 'object' ? constraints.video : null;
      const maxWidth = limit(video?.width, MAX_WIDTH);
      const maxHeight = limit(video?.height, MAX_HEIGHT);
      const maxFrameRate = limit(video?.frameRate, MAX_FRAME_RATE);
      return {
        __proto__: null,
        audio: false,
        video: {
          __proto__: null,
          mandatory: {
            __proto__: null,
            chromeMediaSource: 'desktop',
            chromeMediaSourceId: '' + source,
            maxWidth: +maxWidth,
            maxHeight: +maxHeight,
            maxFrameRate: +maxFrameRate,
          },
        },
      };
    };

    const watchTrack = track => {
      const stop = track.stop;
      const clone = track.clone;
      stops.set(track, stop);
      live.add(track);
      track.stop = function () {
        apply(stop, track, []);
        live.delete(track);
      };
      track.clone = function () {
        const copy = apply(clone, track, []);
        watchTrack(copy);
        return copy;
      };
      track.addEventListener('ended', () => live.delete(track));
    };

    const watchStream = stream => {
      stream.getTracks().forEach(watchTrack);
      const clone = stream.clone;
      stream.clone = function () {
        return watchStream(apply(clone, stream, []));
      };
      return stream;
    };

    const stopAll = () => {
      for (const track of [...live]) {
        const stop = stops.get(track);
        if (stop) apply(stop, track, []);
        // Stopping from outside looks like the source going away, which pages
        // listen for. A plain stop() would leave their call UI showing it live.
        track.dispatchEvent(new Event('ended'));
      }
    };

    const useOriginal = async (mediaDevices, constraints) =>
      watchStream(await apply(originalDisplayMedia, mediaDevices, [constraints]));

    const capture = (mediaDevices, constraints) =>
      new NativePromise((resolve, reject) => {
        const id = 'r' + nextRequest++;
        const fallBack = () => resolve(useOriginal(mediaDevices, constraints));
        // The app has to drop what it set aside for this attempt first, or the
        // main display would be shared without the user being asked.
        const failed = () => ask(id, { kind: 'failed', id }, fallBack);
        const start = wanted => {
          let stream;
          try {
            stream = apply(userMedia, mediaDevices, [wanted]);
          } catch {
            return failed();
          }
          apply(then, stream, [got => resolve(watchStream(got)), failed]);
        };
        ask(id, { kind: 'pick', id }, opened => {
          if (!opened) return fallBack();
          if (opened.event !== 'opened') return reject(refused());
          answer(id, picked => {
            if (picked.event !== 'picked') return reject(refused());
            let wanted;
            try {
              wanted = sourceConstraints(picked.source, constraints);
            } catch {
              return failed();
            }
            // Asked for in the same breath as the app says it is armed, with
            // nothing of the page's in between. Without that, the strip asks.
            ask(id, { kind: 'capturing', id }, () => start(wanted));
          });
        });
      });

    defineProperty(devices, 'getDisplayMedia', {
      __proto__: null,
      value: function getDisplayMedia(constraints) {
        // Not a request this can improve on, and the original has the right
        // error for it. Nor is one nobody clicked for: a page must not get to
        // bring the picker up by itself.
        const clicked = activation && isActive ? apply(isActive, activation, []) : false;
        if (!token || !clicked || constraints?.video === false) {
          return useOriginal(this, constraints);
        }
        return capture(this, constraints);
      },
      writable: true,
      configurable: true,
      enumerable: true,
    });

    defineProperty(window, '__orbitDisplayCapture', {
      __proto__: null,
      value: reply => {
        // The page can call this too, so a reply counts only with the token,
        // and the first token heard is the one kept: a page that got in first
        // with one of its own is left with a script the app does not answer.
        const said = reply?.token;
        if (typeof said !== 'string') return;
        if (token === null) {
          token = said;
          // `ready` tells the app this document is new.
          send({ kind: 'ready' });
        } else if (said !== token) {
          return;
        }
        if (reply.stop && live.size > 0) stopAll();
        const id = reply.id;
        if (typeof id === 'string') asked[id]?.(reply);
      },
    });
    post({ kind: 'hello' });
  } catch {}
})();
