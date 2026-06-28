// Petit moteur de SFX Web Audio — aucune dépendance, aucun asset.
// Désactivé par défaut (le son surprend) ; activable via le toggle du header.

let ctx = null;
let master = null;
let enabled = false;

function ensure() {
  if (ctx) return ctx;
  try {
    const AC = window.AudioContext || window.webkitAudioContext;
    ctx = new AC();
    master = ctx.createGain();
    master.gain.value = 0.5;
    master.connect(ctx.destination);
  } catch (_) {
    ctx = null;
  }
  return ctx;
}

export function setSoundEnabled(v) {
  enabled = !!v;
  if (enabled) {
    const c = ensure();
    c?.resume?.();
    if (c) blip(1320, 0.05, 'sine', 0.03); // petit feedback d'activation
  }
}

export function isSoundEnabled() {
  return enabled;
}

function blip(freq, dur = 0.08, type = 'sine', gain = 0.05, slideTo = null, when = 0) {
  const c = ensure();
  if (!c || !master) return;
  const t = c.currentTime + Math.max(0, when);
  const osc = c.createOscillator();
  const g = c.createGain();
  osc.type = type;
  osc.frequency.setValueAtTime(freq, t);
  if (slideTo) osc.frequency.exponentialRampToValueAtTime(Math.max(40, slideTo), t + dur);
  g.gain.setValueAtTime(0.0001, t);
  g.gain.exponentialRampToValueAtTime(gain, t + 0.01);
  g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
  osc.connect(g).connect(master);
  osc.start(t);
  osc.stop(t + dur + 0.02);
}

function noiseBurst(dur = 0.25, gain = 0.06) {
  const c = ensure();
  if (!c || !master) return;
  const buffer = c.createBuffer(1, c.sampleRate * dur, c.sampleRate);
  const data = buffer.getChannelData(0);
  for (let i = 0; i < data.length; i++) data[i] = (Math.random() * 2 - 1) * (1 - i / data.length);
  const src = c.createBufferSource();
  const g = c.createGain();
  const filter = c.createBiquadFilter();
  filter.type = 'lowpass';
  filter.frequency.value = 900;
  g.gain.value = gain;
  src.buffer = buffer;
  src.connect(filter).connect(g).connect(master);
  src.start();
  src.stop(c.currentTime + dur + 0.02); // libère le node explicitement
}

// Effets nommés
export function sfx(name) {
  if (!enabled) return;
  const c = ensure();
  if (!c) return;
  switch (name) {
    case 'finding':
      blip(720, 0.06, 'triangle', 0.035);
      break;
    case 'critical':
      blip(420, 0.35, 'sawtooth', 0.06, 110);
      noiseBurst(0.3, 0.05);
      break;
    case 'complete':
      // arpège ascendant planifié sur l'horloge audio (pas de setTimeout)
      [523, 659, 784, 1047].forEach((f, i) => blip(f, 0.18, 'sine', 0.045, null, i * 0.09));
      break;
    case 'start':
      blip(300, 0.25, 'sine', 0.04, 700);
      break;
    default:
      blip(660, 0.06, 'sine', 0.03);
  }
}
