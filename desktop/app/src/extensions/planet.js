// The planet on the welcome page: a lit, turning sphere and its moon, in
// characters. The one on the website (website/src/scripts/planet.js) as a
// plain script, and finer: more and smaller characters, for a planet that is
// most of a window. `orbitPlanet.turning(pre)` draws it and keeps it turning.
const orbitPlanet = (() => {
  const COLS = 164;
  const ROWS = 82;

  // A character is about this much narrower than its line is tall.
  const ASPECT = 0.6;
  // Dark to light. A character's weight is its brightness.
  const RAMP = ' .\'`,:;-~=+<*?oaO0#%&@';

  // Everything is measured in rows, from the planet's middle.
  const RADIUS = 32;
  const ORBIT = RADIUS * 1.4;
  const MOON = 3.7;
  const TILT = 0.36; // the moon's orbit, tipped toward the eye
  const LEAN = -0.3; // and turned, so it rises to the right
  const AXIS = 0.42; // the planet's own lean

  const norm = ([x, y, z]) => {
    const length = Math.hypot(x, y, z);
    return [x / length, y / length, z / length];
  };
  // From up and to the left, a little toward the eye. Down the page is +y.
  const LIGHT = norm([-0.62, -0.5, 0.6]);

  // Noise, for the land: a number from 0 to 1 at every point of space, smooth
  // between the whole-numbered ones.
  const hash = (x, y, z) => {
    let n = Math.imul(x, 374761393) ^ Math.imul(y, 668265263) ^ Math.imul(z, 2147483647);
    n = Math.imul(n ^ (n >>> 13), 1274126177);
    return ((n ^ (n >>> 16)) >>> 0) / 4294967295;
  };
  const smooth = (t) => t * t * (3 - 2 * t);
  const mix = (a, b, t) => a + (b - a) * t;
  const noise = (x, y, z) => {
    const [xi, yi, zi] = [Math.floor(x), Math.floor(y), Math.floor(z)];
    const [u, v, w] = [smooth(x - xi), smooth(y - yi), smooth(z - zi)];
    const at = (dx, dy, dz) => hash(xi + dx, yi + dy, zi + dz);
    return mix(
      mix(mix(at(0, 0, 0), at(1, 0, 0), u), mix(at(0, 1, 0), at(1, 1, 0), u), v),
      mix(mix(at(0, 0, 1), at(1, 0, 1), u), mix(at(0, 1, 1), at(1, 1, 1), u), v),
      w,
    );
  };
  const land = (x, y, z) => 0.55 * noise(x * 1.7, y * 1.7, z * 1.7) + 0.3 * noise(x * 3.6, y * 3.6, z * 3.6) + 0.15 * noise(x * 7.4, y * 7.4, z * 7.4);

  const lit = ([x, y, z]) => Math.max(0, x * LIGHT[0] + y * LIGHT[1] + z * LIGHT[2]);
  const glyph = (light) => RAMP[Math.max(0, Math.min(RAMP.length - 1, Math.round(light * (RAMP.length - 1))))];

  // Where the moon is at an angle of its orbit. +z is toward the eye.
  const along = (angle) => {
    const [x, y, z] = [Math.cos(angle) * ORBIT, Math.sin(angle) * ORBIT * Math.sin(TILT), Math.sin(angle) * ORBIT * Math.cos(TILT)];
    return [x * Math.cos(LEAN) - y * Math.sin(LEAN), x * Math.sin(LEAN) + y * Math.cos(LEAN), z];
  };

  function planet(seconds) {
    const turn = seconds * 0.22;
    const [cosTurn, sinTurn] = [Math.cos(turn), Math.sin(turn)];
    const [cosAxis, sinAxis] = [Math.cos(AXIS), Math.sin(AXIS)];
    const moon = along(seconds * 0.3 + 2.45);

    const cells = Array.from({ length: ROWS }, () => new Array(COLS).fill(' '));
    const cell = (x, y) => [Math.round(x / ASPECT + COLS / 2), Math.round(y + ROWS / 2)];

    // The orbit, as a dotted line. The part behind the planet is not seen, and
    // the part in front is left off so the planet stays whole.
    for (let step = 0; step < 132; step++) {
      const [x, y, z] = along((step / 132) * Math.PI * 2);
      if (Math.hypot(x, y) < RADIUS + 1.2) continue;
      const [col, row] = cell(x, y);
      if (cells[row]?.[col] === ' ') cells[row][col] = z > 0 ? '·' : '.';
    }

    for (let row = 0; row < ROWS; row++) {
      for (let col = 0; col < COLS; col++) {
        const x = (col - COLS / 2) * ASPECT;
        const y = row - ROWS / 2;

        const flat = x * x + y * y;

        // The moon, where it is beside the planet or nearer than it: going
        // round the back it slips behind the planet's edge, bit by bit.
        const [mx, my] = [x - moon[0], y - moon[1]];
        if (mx * mx + my * my < MOON * MOON) {
          const mz = Math.sqrt(MOON * MOON - mx * mx - my * my);
          if (flat >= RADIUS * RADIUS || moon[2] + mz > Math.sqrt(RADIUS * RADIUS - flat)) {
            cells[row][col] = glyph(0.12 + 0.88 * lit([mx / MOON, my / MOON, mz / MOON]) ** 0.8);
            continue;
          }
        }

        if (flat >= RADIUS * RADIUS) continue;
        const normal = [x / RADIUS, y / RADIUS, Math.sqrt(RADIUS * RADIUS - flat) / RADIUS];

        // The same point on the planet's own surface: lean it back upright,
        // then turn it about the axis.
        const upright = [normal[0] * cosAxis + normal[1] * sinAxis, -normal[0] * sinAxis + normal[1] * cosAxis, normal[2]];
        const surface = [upright[0] * cosTurn + upright[2] * sinTurn, upright[1], -upright[0] * sinTurn + upright[2] * cosTurn];
        const height = land(surface[0] + 7.3, surface[1] + 2.1, surface[2] + 4.9);
        // Bands of cloud along the latitudes, drifting a little slower.
        const bands = 0.5 + 0.5 * Math.sin(upright[1] * 9 + 2.4 * noise(surface[0] * 1.2 + seconds * 0.02, upright[1] * 2.5, surface[2] * 1.2));
        const ground = height > 0.5 ? 0.7 + (height - 0.5) * 1.6 : 0.26 + height * 0.3;
        const albedo = Math.min(1, ground) * (0.8 + 0.2 * bands);

        // The dark side is not drawn but for its edge, which closes the circle.
        const limb = normal[2] < 0.26;
        cells[row][col] = glyph(lit(normal) ** 0.75 * albedo * 1.2 + (limb ? 0.06 : 0));
      }
    }

    return cells.map((line) => line.join('')).join('\n');
  }

  // Draws the planet into a `pre` and keeps it turning: twenty frames a second,
  // not while it is out of sight, and not at all for someone who asked for
  // less motion. It stops for good when the `pre` is taken out of the page.
  function turning(node) {
    node.textContent = planet(0);
    const still = matchMedia('(prefers-reduced-motion: reduce)');
    let seen = true;
    let last = 0;
    let clock = 0;
    new IntersectionObserver(([entry]) => { seen = entry.isIntersecting; }).observe(node);
    const frame = (now) => {
      if (last && !node.isConnected) return;
      requestAnimationFrame(frame);
      if (now - last < 50) return;
      if (seen && !document.hidden && !still.matches && node.offsetParent !== null) {
        clock += Math.min(now - last, 100) / 1000;
        node.textContent = planet(clock);
      }
      last = now;
    };
    requestAnimationFrame(frame);
    return node;
  }
  return { planet, turning };
})();
