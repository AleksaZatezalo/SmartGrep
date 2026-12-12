const { exec } = require('child_process');

function runPing(host, done) {
  exec('ping -c 1 ' + host, (err, stdout) => done(stdout));
}

function runLookup(host, done) {
  if (!/^[a-z0-9]+$/i.test(host)) {
    throw new Error('invalid host');
  }
  exec('nslookup ' + host, (err, stdout) => done(stdout));
}

module.exports = { runPing, runLookup };
