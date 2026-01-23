const express = require('express');
const initDb = require("../parsers/db/db");
const path = require("path");
const fs = require("fs");
const router = express.Router();


function jsonToCsv(data) {
    if (!data.length) return '';

    const headers = Object.keys(data[0]);
    const rows = [
        headers.join(';'),
        ...data.map(row =>
            headers
                .map((h, i) => {
                    const value = String(row[h] ?? '');

                    if (i === 5 || i === 7) {
                        return `"${value.replace(/"/g, '""')}"`;
                    }
                    return value;
                })
                .join(';')
        )
    ];

    return rows.join('\n');
}




router.get('/csv', async function (req, res, next) {
    try {
        const pool = await initDb();
        const db = await pool.connect();

        const data = await db.query(`
        SELECT 
            title as source, (concat(link, text(path))) as link, 
            cve, to_char(joining_date, 'DD.MM.YYYY') as joining_date, 
            name, null as cvss, price_one, etc
        
        FROM public.vulnerabilities INNER JOIN public.sources ON 
            public.vulnerabilities.source_id=public.sources.source_id
        ORDER BY cve DESC;`);

        await db.release();

        const csv = jsonToCsv(data.rows);

        const filePath = path.join(__dirname, '..', 'public', 'files', 'output.csv');
        fs.mkdirSync(path.dirname(filePath), { recursive: true });

        fs.writeFileSync(filePath, csv);

        console.log('CSV создан!');

        res.download(filePath, 'output.csv', (err) => {
            if (err) {
                console.error(err);
                res.status(404).send('Файл не найден');
            }
        });
    } catch (err) {
        console.error(err)
    }
});

router.get('/', async function (req, res, next) {
    res.redirect('/1')
});

router.get('/:page', async function (req, res, next) {
    const page = Number(req.params['page']) - 1;
    try {
        const pool = await initDb();
        const db = await pool.connect();

        const maxPage = await db
            .query(`SELECT ceil(Count(*)/100.0) as maxPage FROM public.vulnerabilities`)
            .then(data => data.rows[0].maxpage);

        const data = await db.query(`
        SELECT 
            title, (concat(link, text(path))) as link, 
            cve, to_char(joining_date, 'DD.MM.YYYY') as joining_date, 
            name, cvss, price_one, etc
        
        FROM public.vulnerabilities INNER JOIN public.sources ON 
            public.vulnerabilities.source_id=public.sources.source_id
        ORDER BY cve DESC
        LIMIT 100
        OFFSET ${100 * page};`);

        await db.release();

        const rows = data.rows;

        res.render('index', {
            data: rows,
            prev: page <= 0 ? maxPage : page,
            next: page === maxPage - 1 ? 1 : page + 2
        });
    } catch (err) {
        console.error(err)
    }
});


module.exports = router;
