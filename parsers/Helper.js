class Helper {
    constructor(db) {
        this.DB = db;
    }

    async sleep(t) {
        await new Promise(resolve => setTimeout(resolve, t));
    }

    getThisYear() {
        return new Date().getFullYear();
    }

    async sendToDb(source_id, cve, cvss, etc, path) {
        const check = await this.DB.query(
            `SELECT cve, cvss, etc FROM public.vulnerabilities
                WHERE source_id=$1 AND cve=$2 AND cvss=$3 and etc=$4`,
            [source_id, cve, cvss, etc]
        );

        if (check.rows.length > 0) return;

        const result = await this.DB.query(
            `INSERT INTO 
                    public.vulnerabilities(source_id, cve, cvss, etc, path) 
                    VALUES ($1,$2,$3,$4,$5) 
                    ON CONFLICT (source_id, UPPER(cve))
                    DO UPDATE SET
                        cvss = EXCLUDED.cvss,
                        etc  = EXCLUDED.etc
                    WHERE (public.vulnerabilities.cvss IS DISTINCT FROM EXCLUDED.cvss
                        OR public.vulnerabilities.etc  IS DISTINCT FROM EXCLUDED.etc) 
                        AND public.vulnerabilities.source_id IS NOT DISTINCT FROM EXCLUDED.source_id;`,
            [source_id, cve, cvss, etc, path]
        );
        if (result.rows.length > 0) {
            console.log(`${source_id === 1 ? 'Mozilla' : 'RedHat'} ${result.command}ED ${cve}`)
        }
    }

    async getLastAddedPath() {
        const result = await this.DB.query(
            `SELECT path FROM public.vulnerabilities
                WHERE path like 'mfsa%' and source_id=1
                ORDER BY path DESC
                LIMIT 1;`);
        return (result.rows.length > 0 ? result.rows[0].path : null);
    }

    async setJob(func) {
        async function job() {
            try {
                await func();

            } catch (err) {
                console.error(err);

            } finally {
                setTimeout(job, 60_000);
            }
        }

        job();
    }


}


module.exports = Helper;