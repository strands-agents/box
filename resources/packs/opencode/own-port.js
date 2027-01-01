// OpenCode starts its server on port 0, and a box on a Mac has one port for it.
const at = process.argv.indexOf("--port");
if (at > 0 && process.argv[at + 1] === "0" && process.env.BOX_OWN_PORT) process.argv[at + 1] = process.env.BOX_OWN_PORT;
