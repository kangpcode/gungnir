// Served by Gungnir's static file engine. Large enough to trigger
// on-the-fly gzip/brotli compression (>= 256 bytes).
const message = [
  'Gungnir static engine:',
  'try_files, weak ETags, 304 Not Modified,',
  'pre-compressed .br/.gz sidecars, dynamic compression,',
  'Cache-Control and immutable Vary headers.',
].join(' ');

document.getElementById('route').textContent = message;
