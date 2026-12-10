// PROTOTYPE (egress broker): Node's fetch and https.get, which ignore the proxy variables.
// Usage: node net-node.js URL
const https = require('https');
const url = process.argv[2];
(async () => {
  try {
    const response = await fetch(url);
    const body = await response.text();
    console.log(`node fetch: ${response.status} ${body.length} chars`);
  } catch (error) {
    console.log(`node fetch: error: ${error.cause ? error.cause.code || error.cause.message : error.message}`);
  }
  await new Promise((resolve) => {
    https.get(url, (response) => {
      let size = 0;
      response.on('data', (chunk) => { size += chunk.length; });
      response.on('end', () => { console.log(`node https.get: ${response.statusCode} ${size} bytes`); resolve(); });
    }).on('error', (error) => { console.log(`node https.get: error: ${error.code || error.message}`); resolve(); });
  });
})();
