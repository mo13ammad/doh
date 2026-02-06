const debug = true

const loki = {
  enabled: false,
  url: "",
}

const dohProviders = [
  {
    main: true,
    host: "cloudflare-dns.com",
    path: "/dns-query",
  },
  {
    host: "dns.google",
    path: "/dns-query",
  },
  {
    host: "dns.quad9.net",
    path: "/dns-query",
  },
  {
    host: "dns10.quad9.net",
    path: "/dns-query",
  },
  {
    host: "dns11.quad9.net",
    path: "/dns-query",
  },
  {
    host: "dns12.quad9.net",
    path: "/dns-query",
  },
  {
    host: "doh.opendns.com",
    path: "/dns-query",
  },
  {
    host: "doh.familyshield.opendns.com",
    path: "/dns-query",
  },
  {
    host: "doh.cleanbrowsing.org",
    path: "/doh/family-filter/",
  },
  {
    host: "doh.cleanbrowsing.org",
    path: "/doh/adult-filter/",
  },
  {
    host: "doh.cleanbrowsing.org",
    path: "/doh/security-filter/",
  },
  {
    host: "dns.adguard-dns.com",
    path: "/dns-query",
  },
  {
    host: "unfiltered.adguard-dns.com",
    path: "/dns-query",
  },
  {
    host: "family.adguard-dns.com",
    path: "/dns-query",
  },
]

const endpoints = {
  "/dns-query": {
    dohProviders: dohProviders,
  },
}

export { debug, loki, endpoints }
