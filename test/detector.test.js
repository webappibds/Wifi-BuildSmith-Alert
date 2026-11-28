import { test } from 'node:test';
import assert from 'node:assert/strict';
import { LinkDetector, estimatePosition, sensitivityToThreshold } from '../src/detector.js';
import { makeLinkModel } from '../src/simulator.js';

test('quiet link calibrates and stays quiet', () => {
  const det = new LinkDetector({ sensitivity: 5 });
  const m = makeLinkModel(56, 1);
  let started = 0, last;
  for (let i = 0; i < 600; i++) { last = det.push(m.frame(i / 10, 0)); if (last.started) started++; }
  assert.equal(last.calibrating, false);
  assert.equal(started, 0, 'no false alarm on a still link');
});

test('movement on a link starts and then ends a motion event', () => {
  const det = new LinkDetector({ sensitivity: 5 });
  const m = makeLinkModel(56, 2);
  let t = 0, started = false, ended = false;
  for (let i = 0; i < 100; i++) det.push(m.frame((t += 0.1), 0));
  for (let i = 0; i < 60; i++) if (det.push(m.frame((t += 0.1), 1)).started) started = true;
  for (let i = 0; i < 80; i++) if (det.push(m.frame((t += 0.1), 0)).ended) ended = true;
  assert.ok(started, 'motion detected');
  assert.ok(ended, 'motion cleared once the area is still');
});

test('sensitivity maps to a sane threshold range', () => {
  assert.equal(sensitivityToThreshold(1), 9);
  assert.equal(sensitivityToThreshold(10), 3);
  assert.equal(sensitivityToThreshold(99), 3);
});

test('position estimate is weighted towards the stronger link', () => {
  const p = estimatePosition([{ x: 0, y: 0, level: 20, motion: true }, { x: 10, y: 0, level: 80, motion: true }, { x: -5, y: 5, level: 90, motion: false }]);
  assert.ok(p.x > 7 && p.x < 9);
  assert.equal(estimatePosition([{ x: 1, y: 1, level: 50, motion: false }]), null);
});
