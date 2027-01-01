// Run from the repository root with Node 24. Only the PNGs ship in the extension.
const { mkdirSync, writeFileSync } = require("node:fs");
const { crc32, deflateSync } = require("node:zlib");

// Rounded rectangles in a 128-unit square. A beacon above three fence posts.
// Each row holds x, y, width, height, corner radius and fill, back to front.
const shapes = [
  [0, 0, 128, 128, 28, "112b32"],
  [50, 18, 28, 28, 14, "bbef68"],
  [18, 28, 22, 8, 4, "bbef68"],
  [88, 28, 22, 8, 4, "bbef68"],
  [22, 66, 18, 40, 5, "f7f9f5"],
  [54, 56, 20, 50, 5, "bbef68"],
  [88, 66, 18, 40, 5, "f7f9f5"],
];

function svg() {
  return [
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" role="img" aria-labelledby="title">',
    "  <title id=\"title\">BeaconFence</title>",
    ...shapes.map(([x, y, w, h, r, fill]) =>
      `  <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${r}" fill="#${fill}"/>`),
    "</svg>",
    "",
  ].join("\n");
}

const layers = shapes.map(([x, y, w, h, r, fill]) => {
  const color = Buffer.from(fill, "hex");
  return (u, v) => {
    const dx = Math.max(x + r - u, u - (x + w - r), 0);
    const dy = Math.max(y + r - v, v - (y + h - r), 0);
    return dx * dx + dy * dy <= r * r ? color : null;
  };
}).reverse();

function chunk(type, bytes) {
  const body = Buffer.concat([Buffer.from(type), bytes]);
  const result = Buffer.alloc(body.length + 8);
  result.writeUInt32BE(bytes.length, 0);
  body.copy(result, 4);
  result.writeUInt32BE(crc32(body), body.length + 4);
  return result;
}

function png(size) {
  const header = Buffer.alloc(13);
  header.writeUInt32BE(size, 0);
  header.writeUInt32BE(size, 4);
  header.set([8, 6], 8); // Eight bits per channel, RGBA.
  const stride = 1 + 4 * size; // Start each row with filter byte zero.
  const pixels = Buffer.alloc(stride * size);
  const samples = 8;
  const scale = 128 / (size * samples);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const rgb = [0, 0, 0];
      let coverage = 0;
      for (let j = 0; j < samples; j++) {
        for (let i = 0; i < samples; i++) {
          const u = (x * samples + i + 0.5) * scale;
          const v = (y * samples + j + 0.5) * scale;
          for (const layer of layers) {
            const color = layer(u, v);
            if (!color) continue;
            for (let c = 0; c < 3; c++) rgb[c] += color[c];
            coverage++;
            break;
          }
        }
      }
      if (coverage === 0) continue;
      const offset = y * stride + 1 + x * 4;
      pixels.set(rgb.map(value => Math.round(value / coverage)), offset);
      pixels[offset + 3] = Math.round(255 * coverage / (samples * samples));
    }
  }
  return Buffer.concat([
    Buffer.from("89504e470d0a1a0a", "hex"),
    chunk("IHDR", header),
    chunk("IDAT", deflateSync(pixels, { level: 9 })),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

mkdirSync("extension/icons", { recursive: true });
writeFileSync("docs/mark.svg", svg());
for (const size of [16, 32, 48, 128]) {
  writeFileSync(`extension/icons/${size}.png`, png(size));
}
