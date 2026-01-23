const Helper = require("./Helper");

async function init(pool) {
    const helper = new Helper(await pool.connect());

    async function parseAll() {

        async function getByPage(page, perPage, public_date=null) {

            let stop = false;

            const part = public_date !== null ? `&before=${public_date.toLocaleString('en-CA')}` : '';

            const jsonData = await fetch(`https://access.redhat.com/hydra/rest/securitydata/cve.json?per_page=${perPage}&page=${page}${part}`)
                .then(res => res.json());

            for (const vulbty of jsonData) {
                const details = await fetch(vulbty.resource_url)
                    .then(res => res.json())
                    .then(json => json.details);

                if (vulbty.CVE === end) stop = true;

                await helper.sendToDb(
                    2,
                    vulbty.CVE,
                    vulbty.cvss3_score,
                    details.length === 2 ? details[1] : details[0],
                    vulbty.CVE,
                    vulbty.public_date)
            }

            return stop;
        }

        let page = 1;
        const end = "CVE-2011-4076";

        let stop = false;

        const public_date = await helper.getLastPublicDate();

        while(!stop) {
            stop = await getByPage(page, 100, public_date);

            page += 1;

            await helper.sleep(500);
        }

        async function find() {
            await getByPage(1, 50);
        }

        helper.setJob(find);

    }

    parseAll();
}

module.exports = init;