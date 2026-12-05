import { recommend } from "./recommender.js";

const form = document.getElementById("recommender-form");
const output = document.getElementById("recommender-results");
const field = (name) => form.elements.namedItem(name);
const number = (name) => field(name).valueAsNumber;
const checked = (name) => field(name).checked;
function render() {
  output.replaceChildren();
  try {
    const result = recommend({
      bytes: number("bytes"), units: number("units"), preferred: field("preferred").value,
      image: { width: number("width"), height: number("height"), opaque: checked("opaque") },
      audio: { samples: number("samples"), fileBytes: number("fileBytes"), pcm16: checked("pcm16") },
      text: { coverUnits: number("coverUnits"), hasJoiners: checked("joiners"), nonBlank: checked("nonBlank") },
      available: { image: true, audio: form.dataset.audio === "true", text: form.dataset.text === "true" },
      imageLimit: Number(form.dataset.imageLimit), audioLimit: Number(form.dataset.audioLimit),
      textLimit: Number(form.dataset.textLimit),
    });
    const heading = document.createElement("p");
    heading.textContent = result.best ? "Recommended now: " + result.best.label : "No compatible available method.";
    output.append(heading);
    const list = document.createElement("ul");
    for (const option of result.options) {
      const item = document.createElement("li");
      const status = !option.available ? "Not available on this branch" : option.compatible ? "Fits estimate" : "Not compatible";
      item.textContent = option.label + " — " + status +
        (option.capacity === null ? "" : "; estimated capacity: " + option.capacity + " bytes") + ". " + option.note;
      list.append(item);
    }
    output.append(list);
  } catch (error) {
    output.textContent = error.message;
  }
}
form.addEventListener("submit", event => { event.preventDefault(); render(); });
