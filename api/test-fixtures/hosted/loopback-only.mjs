// Test-only (api.acceptance.test.ts, "hosted screened send over HTTP"): preloaded into the Hosted LIVE server the test starts
// (node --import tsx --import ./test-fixtures/hosted/loopback-only.mjs src/server.ts), so nothing it does can leave the
// machine: every socket connection that is not to a loopback address or a Unix socket (fetch, the AWS SDK, TLS, pg) is refused
// and reported on stderr as HOSTED_TEST_NETWORK_REFUSED, and the test fails on any such line.
import net from 'node:net';
const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost', '::ffff:127.0.0.1']);
const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  let options = Array.isArray(args[0]) ? args[0][0] : args[0];
  if (typeof options !== 'object' || options === null) options = { port: args[0], host: typeof args[1] === 'string' ? args[1] : undefined };
  if (options.path === undefined && !LOOPBACK.has(options.host ?? 'localhost')) {
    const where = String(options.host) + ':' + String(options.port);
    process.stderr.write('HOSTED_TEST_NETWORK_REFUSED ' + where + '\n');
    process.nextTick(() => this.destroy(new Error('HOSTED_TEST_NETWORK_REFUSED: ' + where)));
    return this;
  }
  return connect.apply(this, args);
};
process.stderr.write('HOSTED_TEST_NETWORK_GUARD on\n');
