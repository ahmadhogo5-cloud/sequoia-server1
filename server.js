const http = require("http");
const https = require("https");
const fs = require("fs");
const path = require("path");
const dns = require("dns").promises;
const net = require("net");

const PORT = Number(process.env.PORT || 3000);

const MAX_SOURCE_BYTES =
    Number(process.env.MAX_SOURCE_BYTES || 10 * 1024 * 1024);

const MAX_CRAWL_PAGES =
    Number(process.env.MAX_CRAWL_PAGES || 1000);

const REQUEST_TIMEOUT_MS =
    Number(process.env.REQUEST_TIMEOUT_MS || 20000);


/*
==================================================
الخدمات الداخلية التي أنت مخول باستخدامها فقط
==================================================

مثال في Render:

PRIVATE_ALLOWED_HOSTS=
192.168.1.20,10.0.0.15,internal.example.local

*/

const PRIVATE_ALLOWED_HOSTS =
    (process.env.PRIVATE_ALLOWED_HOSTS || "")
        .split(",")
        .map(x => x.trim().toLowerCase())
        .filter(Boolean);


/*
==================================================
إعدادات المصادقة

AUTH_CONFIG عبارة عن JSON.

مثال:

{
  "api.example.com": {
    "bearer": "TOKEN"
  },

  "admin.example.com": {
    "cookie": "session=ABC123"
  },

  "service.example.com": {
    "basicUser": "username",
    "basicPassword": "password"
  }
}

يمكن أيضًا استخدام headers مخصصة:

{
  "api.example.com": {
    "headers": {
      "X-API-Key": "YOUR_KEY"
    }
  }
}

لا تضع هذه الأسرار داخل GitHub.
ضع AUTH_CONFIG داخل Environment Variables في Render.
==================================================
*/

let AUTH_CONFIG = {};

try {

    if (process.env.AUTH_CONFIG) {

        AUTH_CONFIG =
            JSON.parse(
                process.env.AUTH_CONFIG
            );
    }

} catch (error) {

    console.error(
        "AUTH_CONFIG JSON غير صحيح"
    );

    AUTH_CONFIG = {};
}


// ==================================================
// JSON RESPONSE
// ==================================================

function sendJSON(
    res,
    statusCode,
    data
) {

    res.writeHead(
        statusCode,
        {
            "Content-Type":
                "application/json; charset=utf-8"
        }
    );

    res.end(
        JSON.stringify(data)
    );
}


// ==================================================
// PRIVATE IP
// ==================================================

function isPrivateIP(ip) {

    if (!net.isIP(ip)) {
        return false;
    }


    const value =
        ip.toLowerCase();


    // IPv4 localhost

    if (
        value === "127.0.0.1"
    ) {
        return true;
    }


    // IPv6 localhost

    if (
        value === "::1"
    ) {
        return true;
    }


    // 10.0.0.0/8

    if (
        value.startsWith("10.")
    ) {
        return true;
    }


    // 192.168.0.0/16

    if (
        value.startsWith("192.168.")
    ) {
        return true;
    }


    // Link-local

    if (
        value.startsWith("169.254.")
    ) {
        return true;
    }


    // 172.16.0.0/12

    const parts =
        value.split(".");


    if (
        parts.length === 4 &&
        parts[0] === "172"
    ) {

        const second =
            Number(parts[1]);


        if (
            second >= 16 &&
            second <= 31
        ) {
            return true;
        }
    }


    // IPv6 private

    if (
        value.startsWith("fc") ||
        value.startsWith("fd") ||
        value.startsWith("fe80:")
    ) {
        return true;
    }


    return false;
}


// ==================================================
// هل المضيف الداخلي مصرح به؟
// ==================================================

function privateHostAllowed(
    hostname
) {

    hostname =
        hostname.toLowerCase();


    return PRIVATE_ALLOWED_HOSTS.some(
        allowed => {

            return (
                hostname === allowed ||
                hostname.endsWith(
                    "." + allowed
                )
            );
        }
    );
}


// ==================================================
// URL VALIDATION
// ==================================================

async function validateURL(
    inputURL
) {

    let url;


    try {

        url =
            new URL(inputURL);

    } catch {

        throw new Error(
            "الرابط غير صالح"
        );
    }


    if (
        url.protocol !== "http:" &&
        url.protocol !== "https:"
    ) {

        throw new Error(
            "يسمح فقط بـ HTTP و HTTPS"
        );
    }


    const hostname =
        url.hostname
            .toLowerCase();


    /*
    إذا كان المستخدم أدخل IP مباشرة.
    يسمح بالخاص فقط إذا كان ضمن
    PRIVATE_ALLOWED_HOSTS.
    */

    if (
        net.isIP(hostname) &&
        isPrivateIP(hostname)
    ) {

        if (
            !privateHostAllowed(
                hostname
            )
        ) {

            throw new Error(
                "عنوان الشبكة الداخلية غير مصرح به"
            );
        }


        return url;
    }


    /*
    localhost وخدمات .local
    يمكن استخدامها فقط إذا وضعتها
    صراحة في PRIVATE_ALLOWED_HOSTS.
    */

    if (
        hostname === "localhost" ||
        hostname.endsWith(".local")
    ) {

        if (
            !privateHostAllowed(
                hostname
            )
        ) {

            throw new Error(
                "المضيف الداخلي غير مصرح به"
            );
        }


        return url;
    }


    /*
    DNS
    */

    let addresses;


    try {

        addresses =
            await dns.lookup(
                hostname,
                {
                    all: true
                }
            );

    } catch {

        throw new Error(
            "تعذر حل اسم النطاق"
        );
    }


    if (
        addresses.length === 0
    ) {

        throw new Error(
            "لم يتم العثور على IP للموقع"
        );
    }


    for (
        const item of addresses
    ) {

        if (
            isPrivateIP(
                item.address
            )
        ) {

            if (
                !privateHostAllowed(
                    hostname
                )
            ) {

                throw new Error(
                    "النطاق يشير إلى شبكة داخلية غير مصرح بها"
                );
            }
        }
    }


    return url;
}


// ==================================================
// إعداد Authentication لكل Host
// ==================================================

function buildHeaders(
    url
) {

    const hostname =
        url.hostname
            .toLowerCase();


    const headers = {

        "User-Agent":
            "Authorized-ID-Crawler/2.0",

        "Accept":
            "text/html,text/plain,application/json;q=0.9,*/*;q=0.5",

        "Accept-Language":
            "en-US,en;q=0.8"
    };


    /*
    نبحث عن إعدادات المضيف الحالي فقط.
    هذا يمنع إرسال Token لموقع آخر.
    */

    const auth =
        AUTH_CONFIG[hostname];


    if (!auth) {

        return headers;
    }


    // Bearer Token

    if (
        typeof auth.bearer === "string" &&
        auth.bearer
    ) {

        headers["Authorization"] =
            "Bearer " +
            auth.bearer;
    }


    // Cookie لجلسة مصرح بها

    if (
        typeof auth.cookie === "string" &&
        auth.cookie
    ) {

        headers["Cookie"] =
            auth.cookie;
    }


    // Basic Authentication

    if (
        typeof auth.basicUser === "string" &&
        typeof auth.basicPassword === "string"
    ) {

        const encoded =
            Buffer
                .from(
                    auth.basicUser +
                    ":" +
                    auth.basicPassword
                )
                .toString(
                    "base64"
                );


        headers["Authorization"] =
            "Basic " +
            encoded;
    }


    // Custom API headers

    if (
        auth.headers &&
        typeof auth.headers === "object"
    ) {

        for (
            const [key, value]
            of Object.entries(
                auth.headers
            )
        ) {

            if (
                typeof value === "string"
            ) {

                headers[key] =
                    value;
            }
        }
    }


    return headers;
}


// ==================================================
// FETCH PAGE
// ==================================================

async function fetchPage(
    inputURL,
    redirects = 0
) {

    if (
        redirects > 5
    ) {

        throw new Error(
            "عدد Redirect أكبر من المسموح"
        );
    }


    const url =
        await validateURL(
            inputURL
        );


    const client =
        url.protocol === "https:"
            ? https
            : http;


    const headers =
        buildHeaders(
            url
        );


    return new Promise(
        (
            resolve,
            reject
        ) => {

            let finished =
                false;


            const request =
                client.get(

                    url,

                    {
                        headers
                    },

                    response => {


                        /*
                        Redirect
                        */

                        if (
                            response.statusCode >= 300 &&
                            response.statusCode < 400 &&
                            response.headers.location
                        ) {

                            response.resume();


                            const nextURL =
                                new URL(
                                    response.headers.location,
                                    url
                                ).href;


                            /*
                            الرابط الجديد سيمر من جديد على:

                            validateURL()
                            buildHeaders()

                            وبالتالي لا تنتقل
                            Cookies أو Tokens
                            تلقائيًا إلى Host مختلف.
                            */

                            fetchPage(
                                nextURL,
                                redirects + 1
                            )
                                .then(resolve)
                                .catch(reject);


                            return;
                        }


                        /*
                        لا نحاول تجاوز
                        Authentication / Authorization.
                        */

                        if (
                            response.statusCode === 401
                        ) {

                            response.resume();

                            reject(
                                new Error(
                                    "401 Unauthorized - بيانات المصادقة غير صحيحة أو غير موجودة"
                                )
                            );

                            return;
                        }


                        if (
                            response.statusCode === 403
                        ) {

                            response.resume();

                            reject(
                                new Error(
                                    "403 Forbidden - الحساب أو Token لا يمتلك الصلاحية المطلوبة"
                                )
                            );

                            return;
                        }


                        if (
                            response.statusCode < 200 ||
                            response.statusCode >= 300
                        ) {

                            response.resume();

                            reject(
                                new Error(
                                    "HTTP " +
                                    response.statusCode
                                )
                            );

                            return;
                        }


                        const contentType =
                            response.headers[
                                "content-type"
                            ] || "";


                        let totalBytes = 0;

                        const chunks = [];


                        response.on(
                            "data",
                            chunk => {

                                if (
                                    finished
                                ) {
                                    return;
                                }


                                totalBytes +=
                                    chunk.length;


                                if (
                                    totalBytes >
                                    MAX_SOURCE_BYTES
                                ) {

                                    finished =
                                        true;


                                    request.destroy();


                                    reject(
                                        new Error(
                                            "حجم الصفحة تجاوز الحد"
                                        )
                                    );


                                    return;
                                }


                                chunks.push(
                                    chunk
                                );
                            }
                        );


                        response.on(
                            "end",
                            () => {

                                if (
                                    finished
                                ) {
                                    return;
                                }


                                finished =
                                    true;


                                resolve(
                                    {

                                        url:
                                            url.href,

                                        status:
                                            response.statusCode,

                                        contentType,

                                        body:
                                            Buffer
                                                .concat(
                                                    chunks
                                                )
                                                .toString(
                                                    "utf8"
                                                )
                                    }
                                );
                            }
                        );


                        response.on(
                            "error",
                            error => {

                                if (
                                    !finished
                                ) {

                                    finished =
                                        true;

                                    reject(
                                        error
                                    );
                                }
                            }
                        );
                    }
                );


            request.setTimeout(
                REQUEST_TIMEOUT_MS,
                () => {

                    if (
                        !finished
                    ) {

                        finished =
                            true;


                        request.destroy();


                        reject(
                            new Error(
                                "انتهت مهلة الاتصال"
                            )
                        );
                    }
                }
            );


            request.on(
                "error",
                error => {

                    if (
                        !finished
                    ) {

                        finished =
                            true;

                        reject(
                            error
                        );
                    }
                }
            );
        }
    );
}


// ==================================================
// ID EXTRACTION
// ==================================================

function extractIDs(
    text
) {

    const regex =
        /(?:[?&\/]|\b)id=([A-Za-z0-9_-]+)/gi;


    const ids =
        new Set();


    let match;


    while (
        (
            match =
                regex.exec(
                    text
                )
        ) !== null
    ) {

        ids.add(
            match[1]
        );
    }


    return [
        ...ids
    ];
}


// ==================================================
// LINK EXTRACTION
// ==================================================

function extractLinks(
    html,
    baseURL,
    hostname
) {

    const links =
        new Set();


    const regex =
        /href\s*=\s*["']([^"'#]+)["']/gi;


    let match;


    while (
        (
            match =
                regex.exec(
                    html
                )
        ) !== null
    ) {

        try {

            const absolute =
                new URL(
                    match[1],
                    baseURL
                );


            if (
                absolute.protocol !== "http:" &&
                absolute.protocol !== "https:"
            ) {

                continue;
            }


            /*
            الزحف التلقائي يبقى
            داخل Host البداية.

            للبحث في عدة Hosts:
            أرسل عدة startUrls.
            */

            if (
                absolute.hostname
                    .toLowerCase()
                !==
                hostname
                    .toLowerCase()
            ) {

                continue;
            }


            absolute.hash =
                "";


            /*
            لا نقبل Credentials
            داخل URL نفسه.
            Authentication تأتي
            من AUTH_CONFIG.
            */

            absolute.username =
                "";

            absolute.password =
                "";


            links.add(
                absolute.href
            );

        } catch {

        }
    }


    return [
        ...links
    ];
}


// ==================================================
// CRAWL ONE SITE
// ==================================================

async function crawlSite(
    startURL,
    globalIDs,
    globalVisited,
    errors
) {

    const start =
        await validateURL(
            startURL
        );


    const hostname =
        start.hostname
            .toLowerCase();


    const queue = [
        start.href
    ];


    const queued =
        new Set([
            start.href
        ]);


    while (
        queue.length > 0 &&
        globalVisited.size <
        MAX_CRAWL_PAGES
    ) {

        const current =
            queue.shift();


        if (
            globalVisited.has(
                current
            )
        ) {

            continue;
        }


        globalVisited.add(
            current
        );


        try {

            const page =
                await fetchPage(
                    current
                );


            const ids =
                extractIDs(
                    page.body
                );


            for (
                const id of ids
            ) {

                globalIDs.add(
                    id
                );
            }


            if (
                page.contentType
                    .toLowerCase()
                    .includes(
                        "text/html"
                    )
            ) {

                const links =
                    extractLinks(
                        page.body,
                        page.url,
                        hostname
                    );


                for (
                    const link of links
                ) {

                    if (
                        !globalVisited.has(
                            link
                        ) &&
                        !queued.has(
                            link
                        )
                    ) {

                        queued.add(
                            link
                        );

                        queue.push(
                            link
                        );
                    }
                }
            }

        } catch (error) {

            errors.push(
                {
                    url:
                        current,

                    error:
                        error.message
                }
            );
        }
    }
}


// ==================================================
// MULTI-SITE CRAWLER
// ==================================================

async function crawl(
    startUrls
) {

    const ids =
        new Set();


    const visited =
        new Set();


    const errors =
        [];


    for (
        const startURL
        of startUrls
    ) {

        if (
            visited.size >=
            MAX_CRAWL_PAGES
        ) {

            break;
        }


        try {

            await crawlSite(
                startURL,
                ids,
                visited,
                errors
            );

        } catch (error) {

            errors.push(
                {
                    url:
                        startURL,

                    error:
                        error.message
                }
            );
        }
    }


    return {

        pagesVisited:
            visited.size,

        count:
            ids.size,

        ids:
            [...ids],

        errors,

        stoppedBecauseLimit:
            visited.size >=
            MAX_CRAWL_PAGES
    };
}


// ==================================================
// READ REQUEST BODY
// ==================================================

function readBody(
    req
) {

    return new Promise(
        (
            resolve,
            reject
        ) => {

            let body = "";

            let size = 0;


            req.on(
                "data",
                chunk => {

                    size +=
                        chunk.length;


                    if (
                        size >
                        1024 * 1024
                    ) {

                        reject(
                            new Error(
                                "حجم الطلب كبير جدًا"
                            )
                        );


                        req.destroy();


                        return;
                    }


                    body +=
                        chunk.toString();
                }
            );


            req.on(
                "end",
                () => {

                    resolve(
                        body
                    );
                }
            );


            req.on(
                "error",
                reject
            );
        }
    );
}


// ==================================================
// SERVER
// ==================================================

const server =
    http.createServer(

        async (
            req,
            res
        ) => {


            // الصفحة الرئيسية

            if (
                req.method === "GET" &&
                req.url === "/"
            ) {

                const filePath =
                    path.join(
                        __dirname,
                        "public",
                        "index.html"
                    );


                fs.readFile(
                    filePath,
                    (
                        error,
                        data
                    ) => {

                        if (
                            error
                        ) {

                            res.writeHead(
                                500,
                                {
                                    "Content-Type":
                                        "text/plain; charset=utf-8"
                                }
                            );


                            res.end(
                                "تعذر قراءة index.html"
                            );


                            return;
                        }


                        res.writeHead(
                            200,
                            {
                                "Content-Type":
                                    "text/html; charset=utf-8"
                            }
                        );


                        res.end(
                            data
                        );
                    }
                );


                return;
            }


            // API Crawl

            if (
                req.method === "POST" &&
                req.url === "/api/crawl"
            ) {

                try {

                    const rawBody =
                        await readBody(
                            req
                        );


                    let data;


                    try {

                        data =
                            JSON.parse(
                                rawBody
                            );

                    } catch {

                        throw new Error(
                            "JSON غير صحيح"
                        );
                    }


                    let startUrls =
                        data.startUrls;


                    if (
                        !Array.isArray(
                            startUrls
                        ) &&
                        data.url
                    ) {

                        startUrls = [
                            data.url
                        ];
                    }


                    if (
                        !Array.isArray(
                            startUrls
                        )
                    ) {

                        throw new Error(
                            "يجب إرسال startUrls"
                        );
                    }


                    startUrls =
                        startUrls
                            .map(
                                value =>
                                    String(
                                        value
                                    ).trim()
                            )
                            .filter(
                                Boolean
                            );


                    if (
                        startUrls.length === 0
                    ) {

                        throw new Error(
                            "أدخل رابطًا واحدًا على الأقل"
                        );
                    }


                    for (
                        const item
                        of startUrls
                    ) {

                        await validateURL(
                            item
                        );
                    }


                    const result =
                        await crawl(
                            startUrls
                        );


                    sendJSON(
                        res,
                        200,
                        {
                            success:
                                true,

                            pagesVisited:
                                result.pagesVisited,

                            count:
                                result.count,

                            ids:
                                result.ids,

                            errors:
                                result.errors,

                            stoppedBecauseLimit:
                                result.stoppedBecauseLimit
                        }
                    );

                } catch (error) {

                    sendJSON(
                        res,
                        400,
                        {
                            success:
                                false,

                            error:
                                error.message
                        }
                    );
                }


                return;
            }


            sendJSON(
                res,
                404,
                {
                    success:
                        false,

                    error:
                        "المسار غير موجود"
                }
            );
        }
    );


// ==================================================
// START
// ==================================================

server.listen(
    PORT,
    "0.0.0.0",
    () => {

        console.log(
            "Server running on port " +
            PORT
        );


        console.log(
            "MAX_CRAWL_PAGES = " +
            MAX_CRAWL_PAGES
        );


        console.log(
            "Private allowed hosts:",
            PRIVATE_ALLOWED_HOSTS
        );


        console.log(
            "Authenticated hosts:",
            Object.keys(
                AUTH_CONFIG
            )
        );
    }
);
