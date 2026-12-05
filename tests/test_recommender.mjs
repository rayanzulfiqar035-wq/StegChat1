import test from "node:test";
import assert from "node:assert/strict";
import { recommend } from "../static/js/recommender.js";
const input = { bytes: 100, units: 100, image: {width: 256, height: 256, opaque: true},
  audio: {samples: 100000, fileBytes: 200044, pcm16: true},
  text: {coverUnits: 100, nonBlank: true, hasJoiners: false},
  available: {image: true, audio: true, text: true} };
test("available preferred compatible carriers are recommended", () => {
  for (const preferred of ["image", "audio", "text"])
    assert.equal(recommend({...input, preferred}).best.id, preferred);
});
test("branch-only methods cannot win", () => {
  assert.equal(recommend({...input, available: {image: true}, preferred: "audio"}).best.id, "image");
  assert.equal(recommend({...input, available: {}}).best.id, "encrypted");
});
test("capacity includes framing overhead and validates formats", () => {
  const options = recommend(input).options;
  assert.equal(options.find(o => o.id === "image").capacity, 12256);
  assert.equal(options.find(o => o.id === "audio").capacity, 1218);
  assert.equal(options.find(o => o.id === "text").capacity, 133);
  assert.equal(recommend({...input, text:{...input.text, hasJoiners:true}}).options.find(o => o.id === "text").compatible, false);
  assert.equal(recommend({...input, audio:{...input.audio, fileBytes: 44}}).options.find(o => o.id === "audio").compatible, false);
});
test("unsupported carriers and invalid size are handled explicitly", () => {
  assert.equal(recommend(input).options.find(o => o.id === "video").available, false);
  assert.throws(() => recommend({...input, bytes: 0}));
  assert.throws(() => recommend({...input, units: 2001}));
});
