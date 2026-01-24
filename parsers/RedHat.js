const Helper = require("./Helper");

async function init(pool) {
    const helper = new Helper(await pool.connect());

    async function parseAll() {

        async function getByPage(page, perPage) {

            const jsonData = await fetch(`https://access.redhat.com/hydra/rest/securitydata/cve.json?per_page=${perPage}&page=${page}`)
                .then(res => res.json());

            for (const vulbty of jsonData) {
                const details = await fetch(vulbty.resource_url)
                    .then(res => res.json())
                    .then(json => json.details);

                await helper.sendToDb(
                    2,
                    vulbty.CVE,
                    vulbty.cvss3_score,
                    details.length === 2 ? details[1] : details[0],
                    vulbty.CVE)
            }

            return jsonData.length === 0;
        }

        let page = 1;
        let stop = false;

        while(!stop) {
            stop = await getByPage(page, 100);

            page += 1;

            await helper.sleep(500);
        }

        async function find() {
            await getByPage(1, 100);
        }

        helper.setJob(find);

    }

    parseAll();
}

module.exports = init;