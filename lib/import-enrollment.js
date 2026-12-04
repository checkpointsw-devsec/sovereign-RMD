'use strict';

const { openDatabase } = require('./portal-database');
const { importEnrollment } = require('./enrollment-database');

async function main() {
    if (process.argv.length !== 3) throw new Error('Usage: node Import-Enrollment.js <enrollment.json>');
    const store = openDatabase();
    try {
        const count = await importEnrollment(store, process.argv[2]);
        console.log('Imported enrollment settings and ' + count + ' profiles. The original file was not changed.');
    } finally {
        store.db.close();
    }
}

main().catch(error => {
    console.error('Enrollment import failed: ' + error.message);
    process.exitCode = 1;
});
