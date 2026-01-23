const cheerio = require("cheerio");
const Helper = require("./Helper");

async function init(pool) {
    const helper = new Helper(await pool.connect());

    async function parseAll() {

        async function getByYear(path) {
            const res = await fetch(`https://www.mozilla.org/en-US/security/advisories/${path}/`);

            if (!res.ok) {
                return false;
            }

            const pageText = await res.text();

            const $ = cheerio.load(pageText);

            $('section.cve').each(async (_, section) => {
                const cve = $(section)
                    .find('h4')
                    .attr('id');

                const etc = $(section)
                    .find('h5:contains("Description")')
                    .next('p')
                    .text()
                    .trim();

                await helper.sendToDb(1, cve, null, etc, path);
            });

            return true;
        }

        async function find() {

            const path = `mfsa${lastYear}-${String(id).padStart(2, '0')}`;
            const found = await getByYear(path);

            if (found) {
                id += 1;
            } else {
                if (lastYear === helper.getThisYear()) {
                    return false;
                }
                lastYear += 1;
                id = 1;
            }
            return true;
        }

        let id = 85;
        let lastYear = 2016;

        await helper.getLastAddedPath().then(value => {
            if (value !== null) {
                id = Number(value.substring(9));
                lastYear = Number(value.substring(4, 8));
            }
        });

        while (true) {
            if (!await find()) {
                break;
            }

            await helper.sleep(500);
        }

        helper.setJob(find);

    }

    parseAll();
}

module.exports = init;
