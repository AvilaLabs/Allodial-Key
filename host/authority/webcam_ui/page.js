'use strict';
// The key came after the # of the link, which no server sees; it is kept for this tab only, out of the address and
// the history.
const found = /^#key=([0-9a-f]{64})$/.exec(location.hash);
if (found) {
  sessionStorage.setItem('key', found[1]);
  history.replaceState(null, '', '/');
}
const ask = (path, more = {}) => fetch(path, { ...more, headers: { 'X-Key': sessionStorage.getItem('key') || '' } });
const $ = (s) => document.querySelector(s);
const video = $('video'), code = $('#code canvas'), select = $('#which select');
const WORDS = {
  idle: ['Nothing to sign', 'A request will show up here.'],
  ask: ['Show this code to the device', 'On the device, open Air gap (QR). When it answers with a code of its own, hold its screen up to the webcam.'],
  next: ['Press the button, then show this code to the device', 'The button is at the top left of the device. It goes back to scanning, and then answers with its next code.'],
  read: ['Reading the device', 'Keep its screen in view.'],
  press: ['Got it', 'Press the button at the top left of the device.'],
};
let serial = -1, frames = [], at = 0, trouble = '';

function say(phase) {
  const [title, note] = WORDS[phase];
  $('#title').textContent = title;
  $('#note').textContent = trouble || note;
}

function draw() {
  if (!frames.length) return;
  const f = frames[at++ % frames.length], bits = atob(f.bits);
  code.width = f.width; code.height = f.height;
  const c = code.getContext('2d'), image = c.createImageData(f.width, f.height);
  for (let i = 0; i < f.width * f.height; i++) {
    const dark = bits.charCodeAt(i >> 3) >> (7 - (i & 7)) & 1;
    image.data.fill(dark ? 0 : 255, 4 * i, 4 * i + 3);
    image.data[4 * i + 3] = 255;
  }
  c.putImageData(image, 0, 0);
}

async function show(s) {
  if (s.serial !== serial) {
    const got = s.phase === 'ask' ? await (await ask('/codes')).json() : { serial: s.serial, frames: [] };
    serial = got.serial; frames = got.frames; at = 0;
    $('#code').hidden = !frames.length;
    draw();
  }
  say(s.phase === 'ask' && s.press ? 'next' : s.phase);
  const bar = $('progress');
  bar.hidden = s.phase !== 'read';
  bar.value = s.total ? Math.min(s.have / s.total, 1) : 0;
}

const eye = document.createElement('canvas');
function picture() {
  const w = video.videoWidth, h = video.videoHeight;
  if (!w || video.readyState < 2) return null;
  const k = Math.min(1, 1280 / w, 720 / h);
  eye.width = Math.round(w * k); eye.height = Math.round(h * k);
  const c = eye.getContext('2d', { willReadFrequently: true });
  c.drawImage(video, 0, 0, eye.width, eye.height);
  const p = c.getImageData(0, 0, eye.width, eye.height).data, grey = new Uint8Array(eye.width * eye.height);
  for (let i = 0; i < grey.length; i++) grey[i] = (p[4 * i] * 77 + p[4 * i + 1] * 150 + p[4 * i + 2] * 29) >> 8;
  return grey;
}

async function look() {
  let wait = 250;
  try {
    const grey = $('#title').dataset.phase === 'busy' ? picture() : null;
    const r = grey ? await ask(`/look?width=${eye.width}&height=${eye.height}`, { method: 'POST', body: grey }) : await ask('/state');
    if (!r.ok) throw new Error(r.status);
    const s = await r.json(), busy = s.phase === 'ask' || s.phase === 'read';
    $('#title').dataset.phase = busy ? 'busy' : '';
    await show(s);
    if (grey && busy) wait = 30;
  } catch (e) {
    frames = []; serial = -1;
    $('#code').hidden = true; $('progress').hidden = true;
    video.srcObject?.getTracks().forEach((t) => t.stop());
    $('#both').hidden = $('#which').hidden = true;
    $('#title').textContent = 'Finished';
    $('#note').textContent = 'The camera is off and this page can be closed. If the device still shows a code, press the button at its top left.';
    return;
  }
  setTimeout(look, wait);
}

async function camera(id) {
  try {
    video.srcObject?.getTracks().forEach((t) => t.stop());
    video.srcObject = await navigator.mediaDevices.getUserMedia({
      audio: false, video: { width: { ideal: 1280 }, height: { ideal: 720 }, ...(id ? { deviceId: { exact: id } } : {}) } });
    trouble = '';
    const all = (await navigator.mediaDevices.enumerateDevices()).filter((d) => d.kind === 'videoinput');
    const used = video.srcObject.getVideoTracks()[0].getSettings().deviceId;
    select.replaceChildren(...all.map((d, i) => new Option(d.label || `Camera ${i + 1}`, d.deviceId, false, d.deviceId === used)));
    $('#which').hidden = all.length < 2;
  } catch (e) {
    trouble = e.name === 'NotAllowedError' ? 'The browser was not allowed to use the camera. Allow it for this page and reload.'
      : e.name === 'NotFoundError' ? 'No camera was found on this computer.' : `The camera would not start (${e.name}). Another program may be using it.`;
  }
}

select.onchange = () => camera(select.value);
setInterval(draw, 200);
camera();
look();
