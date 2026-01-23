require("dotenv").config();
const {Pool} = require("pg");

const DB_NAME = "parse_data";

let dbPool;

async function initDb() {
    try {

        if (dbPool) return dbPool;

        const tempPool = new Pool({
            host: process.env.PGHOST || "localhost",
            port: process.env.PGPORT || 5432,
            user: process.env.PGUSER || "postgres",
            password: process.env.PGPASSWORD || "",
            database: "postgres"
        });

        const check = await tempPool.query(
            "SELECT 1 FROM pg_database WHERE datname = $1",
            [DB_NAME]
        );

        if (check.rowCount === 0) {
            console.log("Создание БД");
            await tempPool.query(`CREATE DATABASE "${DB_NAME}"`);
            console.log("Успешно");
        }

        await tempPool.end();

        dbPool = new Pool({
            host: process.env.PGHOST || "localhost",
            port: process.env.PGPORT || 5432,
            user: process.env.PGUSER || "postgres",
            password: process.env.PGPASSWORD || "",
            database: DB_NAME
        });

        const res = await dbPool.query(
            `SELECT COUNT(*) as amount 
         FROM information_schema.tables 
         WHERE table_name in ('sources', 'vulnerabilities')`
        );

        if (res.rows.length < 2) {
            console.log("Запуск скрипта и создание таблиц");
            await dbPool.query("BEGIN");

            try {
                await dbPool.query(`
                CREATE TABLE IF NOT EXISTS public.sources
                (
                    source_id serial PRIMARY KEY,
                    title character varying(50) NOT NULL,
                    link text NOT NULL
                );

                CREATE TABLE IF NOT EXISTS public.vulnerabilities
                (
                    vulnerability_id serial PRIMARY KEY,
                    source_id integer NOT NULL,
                    cve character varying(20) NOT NULL,
                    joining_date timestamp without time zone NOT NULL DEFAULT now(),
                    name text,
                    cvss numeric(4,1) DEFAULT 0.0 CHECK (cvss BETWEEN 0 AND 10),
                    price_one money,
                    etc text NOT NULL,
                    path character varying(50) NOT NULL,
                    public_date timestamp without time zone
                );

                ALTER TABLE IF EXISTS public.vulnerabilities
                    ADD FOREIGN KEY (source_id)
                    REFERENCES public.sources (source_id) MATCH SIMPLE
                    ON UPDATE NO ACTION
                    ON DELETE NO ACTION
                    NOT VALID;
                        
                CREATE INDEX IF NOT EXISTS idx_vulnerabilities_source_id
                    ON public.vulnerabilities(source_id);
                    
                CREATE UNIQUE INDEX IF NOT EXISTS idx_vulnerabilities_source_id_cve
                    ON public.vulnerabilities (source_id, UPPER(cve));

                CREATE INDEX IF NOT EXISTS idx_sources_title
                     ON public.sources(title);
                     
                INSERT INTO public.sources(title, link) VALUES
                ('www.mozilla.org', 'https://www.mozilla.org/en-US/security/advisories/'),
                ('access.redhat.com', 'https://access.redhat.com/security/cve/')
            `);

                await dbPool.query("COMMIT");
                console.log("Таблицы созданы");

            } catch (e) {
                console.warn(`Ошибка во время выполнения скрипта: ${e}`);
                await dbPool.query("ROLLBACK");
            }
        } else {
            console.log("БД уже готова");
        }

        return dbPool;
    } catch (err) {
        console.error(err);
    }
}

module.exports = initDb;
