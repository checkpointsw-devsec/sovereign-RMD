'use strict';

const fs = require('node:fs');

// Creates a new file readable and writable only by the portal's account (mode 0600). Fails if the file exists.
async function writePrivateFile(file, data) {
    fs.writeFileSync(file, data, { flag: 'wx', mode: 0o600 });
}

module.exports = { writePrivateFile };
