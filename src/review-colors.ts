/** Terminal colors derived from the theme: an orange between error and warning, and tinted backgrounds. */
type Rgb = [number, number, number];
/** An OpenTUI `RGBA` (channels from 0 to 1) or a `#rrggbb` string. */
export type ThemeColor = string | { readonly r: number; readonly g: number; readonly b: number; readonly intent?: string };

/** Undefined for colors a terminal palette resolves, which have no fixed value to mix. */
function channels(color: ThemeColor | undefined): Rgb | undefined {
  if (typeof color === "string") {
    const match = /^#([0-9a-f]{6})$/i.exec(color);
    return match ? [0, 2, 4].map((i) => parseInt(match[1]!.slice(i, i + 2), 16) / 255) as Rgb : undefined;
  }
  if (!color || (color.intent !== undefined && color.intent !== "rgb")) return undefined;
  const rgb: Rgb = [color.r, color.g, color.b];
  return rgb.every(Number.isFinite) ? rgb : undefined;
}

const hex = (rgb: Rgb) =>
  `#${rgb.map((c) => Math.round(Math.min(1, Math.max(0, c)) * 255).toString(16).padStart(2, "0")).join("")}`;
const linear = (c: number) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
const gamma = (c: number) => (c <= 0.0031308 ? 12.92 * c : 1.055 * c ** (1 / 2.4) - 0.055);

function toOklch(rgb: Rgb): Rgb {
  const [r, g, b] = rgb.map(linear) as Rgb;
  const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b);
  const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b);
  const s = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b);
  const a = 1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s;
  const bb = 0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s;
  return [0.2104542553 * l + 0.793617785 * m - 0.0040720468 * s, Math.hypot(a, bb), Math.atan2(bb, a)];
}

function fromOklch([lightness, chroma, hue]: Rgb): Rgb {
  const a = chroma * Math.cos(hue);
  const b = chroma * Math.sin(hue);
  const l = (lightness + 0.3963377774 * a + 0.2158037573 * b) ** 3;
  const m = (lightness - 0.1055613458 * a - 0.0638541728 * b) ** 3;
  const s = (lightness - 0.0894841775 * a - 1.291485548 * b) ** 3;
  return [
    4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
    -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
    -0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s,
  ].map(gamma) as Rgb;
}

/** Halfway along the shorter hue arc, as CSS `color-mix(in oklch, a, b)`: red and yellow make orange. */
export function mixHue(a: ThemeColor | undefined, b: ThemeColor | undefined): string | undefined {
  const first = channels(a);
  const second = channels(b);
  if (!first || !second) return undefined;
  const [l1, c1, h1] = toOklch(first);
  const [l2, c2, h2] = toOklch(second);
  const turn = ((h2 - h1 + 3 * Math.PI) % (2 * Math.PI)) - Math.PI;
  return hex(fromOklch([(l1 + l2) / 2, (c1 + c2) / 2, h1 + turn / 2]));
}

/** `color` at `alpha` over `background`, flattened, because a terminal cell has no transparency. */
export function tint(background: ThemeColor | undefined, color: ThemeColor | undefined, alpha: number): string | undefined {
  const base = channels(background);
  const top = channels(color);
  if (!base || !top) return undefined;
  return hex(base.map((c, i) => c + (top[i]! - c) * alpha) as Rgb);
}
