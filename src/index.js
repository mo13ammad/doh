// Copyright 2025 Trevor Lauder.
// SPDX-License-Identifier: MIT

import { endpoints, loki, debug } from "./config.js"
import { sendToLoki } from "./loki.js"
import { sendDohRequest } from "./dns.js"
import { supportedAcceptHeaders, contentTypeDnsMessageRegex } from "./consts.js"

import * as dnsPacketImport from "dns-packet"

// Normalize CommonJS/ESM interop for dns-packet.
const dnsPacket = dnsPacketImport?.decode ? dnsPacketImport : dnsPacketImport?.default ?? dnsPacketImport

function _decodeDnsParam(dnsParam) {
  if (typeof dnsParam !== "string" || dnsParam.length === 0) {
    return { ok: false, error: "missing" }
  }

  // Accept base64url (RFC 4648) and standard base64; pad as needed.
  let normalized = dnsParam.replace(/-/g, "+").replace(/_/g, "/")
  const padLength = normalized.length % 4

  if (padLength === 2) {
    normalized += "=="
  } else if (padLength === 3) {
    normalized += "="
  } else if (padLength === 1) {
    return { ok: false, error: "invalid_base64" }
  }

  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(normalized)) {
    return { ok: false, error: "invalid_base64" }
  }

  try {
    const decoded = Buffer.from(normalized, "base64")

    if (decoded.length === 0) {
      return { ok: false, error: "invalid_base64" }
    }

    return { ok: true, bytes: decoded }
  } catch (err) {
    return { ok: false, error: "invalid_base64" }
  }
}

function _skipDnsName(bytes, startOffset) {
  const length = bytes.length
  let offset = startOffset

  while (true) {
    if (offset >= length) {
      return -1
    }

    const labelLength = bytes[offset]

    if (labelLength === 0) {
      return offset + 1
    }

    const labelType = labelLength & 0xc0

    if (labelType === 0xc0) {
      if (offset + 1 >= length) {
        return -1
      }

      const pointer = ((labelLength & 0x3f) << 8) | bytes[offset + 1]

      if (pointer >= length) {
        return -1
      }

      return offset + 2
    }

    if (labelType !== 0) {
      return -1
    }

    if (labelLength > 63) {
      return -1
    }

    offset += 1

    if (offset + labelLength > length) {
      return -1
    }

    offset += labelLength
  }
}

function _validateDnsMessage(bytes) {
  if (!bytes || bytes.length === 0) {
    return { ok: false, error: "empty" }
  }

  if (bytes.length < 12) {
    return { ok: false, error: "invalid_dns" }
  }

  const questionCount = (bytes[4] << 8) | bytes[5]

  if (questionCount < 1) {
    return { ok: false, error: "invalid_dns" }
  }

  let offset = 12

  for (let i = 0; i < questionCount; i += 1) {
    offset = _skipDnsName(bytes, offset)

    if (offset < 0) {
      return { ok: false, error: "invalid_dns" }
    }

    if (offset + 4 > bytes.length) {
      return { ok: false, error: "invalid_dns" }
    }

    offset += 4
  }

  return { ok: true }
}

export default {
  fetch(request, env, ctx) {
    const url = new URL(request.url)

    if (url.pathname in endpoints) {
      const requestEndpoint = endpoints[url.pathname]

      return handleRequest(request, url.pathname, requestEndpoint["dohProviders"], env, ctx)
    } else {
      return new Response("", { status: 404 })
    }
  },
}

async function handleRequest(request, endpoint, dohProviders, env, ctx) {
  const requestTimeStamp = Date.now()
  let question = {}
  let forwardRequest = request

  const method = request.method.toUpperCase()
  const acceptHeader = request.headers.get("Accept") ?? ""
  const contentTypeHeader = request.headers.get("content-type") ?? ""
  const isWireformat =
    (method === "GET" && acceptHeader === "application/dns-message") ||
    (method === "POST" && contentTypeDnsMessageRegex.test(contentTypeHeader))

  if (method === "GET") {
    if (!supportedAcceptHeaders.includes(acceptHeader)) {
      return new Response(`Unsupported Accept header\n\nUse one of: ${supportedAcceptHeaders}`, { status: 406 })
    }

    const { searchParams } = new URL(request.url)

    if (searchParams.has("dns")) {
      const dns = searchParams.get("dns")
      const decoded = _decodeDnsParam(dns)

      if (!decoded.ok) {
        if (decoded.error === "missing") {
          return new Response("GET requests must include one of name or dns as query parameters", { status: 400 })
        }

        return new Response("Failed to decode DNS packet", { status: 400 })
      }

      if (isWireformat) {
        const validation = _validateDnsMessage(decoded.bytes)

        if (!validation.ok) {
          return new Response("Failed to decode DNS packet", { status: 400 })
        }

        const url = new URL(request.url)
        url.search = ""

        const headers = new Headers(request.headers)
        headers.set("Accept", "application/dns-message")
        headers.set("Content-Type", "application/dns-message")
        headers.delete("content-length")

        forwardRequest = new Request(url, {
          method: "POST",
          headers: headers,
          body: decoded.bytes,
        })
      } else {
        try {
          const packet = dnsPacket.decode(decoded.bytes)

          question = {
            name: packet["questions"][0]["name"],
            type: packet["questions"][0]["type"],
          }
        } catch (err) {
          return new Response("Failed to decode DNS packet", { status: 400 })
        }
      }
    } else if (searchParams.has("name")) {
      question = {
        name: searchParams.get("name"),
        type: searchParams.has("type") ? searchParams.get("type") : "",
      }
    } else {
      return new Response("GET requests must include one of name or dns as query parameters", { status: 400 })
    }
  } else if (method === "POST") {
    if (isWireformat) {
      const bodyBuffer = await request.arrayBuffer()
      const bodyBytes = new Uint8Array(bodyBuffer)

      const validation = _validateDnsMessage(bodyBytes)

      if (!validation.ok) {
        return new Response("Failed to decode DNS packet", { status: 400 })
      }

      const headers = new Headers(request.headers)
      headers.set("Accept", "application/dns-message")
      headers.set("Content-Type", "application/dns-message")
      headers.delete("content-length")

      forwardRequest = new Request(request.url, {
        method: "POST",
        headers: headers,
        body: bodyBytes,
      })
    } else {
      const dns = new Uint8Array(await request.clone().arrayBuffer())

      try {
        const packet = dnsPacket.decode(dns)

        question = {
          name: packet["questions"][0]["name"],
          type: packet["questions"][0]["type"],
        }
      } catch (err) {
        return new Response("Failed to decode DNS packet", { status: 400 })
      }
    }
  }

  const results = await Promise.all(
    dohProviders.map((config) => {
      return sendDohRequest(forwardRequest.clone(), config)
    }),
  )

  const responseResultsPossiblyBlocked = results.filter((obj) => {
    return obj.possiblyBlocked === true
  })

  const responseResultsBlocked = results.filter((obj) => {
    return obj.blocked === true
  })

  let newResponse

  if (responseResultsBlocked.length > 0) {
    newResponse = new Response(responseResultsBlocked[0].response.body, responseResultsBlocked[0].response)
  } else if (responseResultsPossiblyBlocked.length > 0) {
    newResponse = new Response(
      responseResultsPossiblyBlocked[0].response.body,
      responseResultsPossiblyBlocked[0].response,
    )
  } else {
    const responseResultsUseAnyResponse = results.filter((obj) => {
      return obj.main === true
    })

    const responseResultsUseSuccessfulResponse = results.filter((obj) => {
      return obj.main === true && obj.failed === false
    })

    if (responseResultsUseAnyResponse.length > 1) {
      newResponse = new Response("Multiple DoH providers have main set to true", { status: 409 })
    } else if (responseResultsUseSuccessfulResponse.length == 0) {
      newResponse = new Response("All providers responded with an error", { status: 502 })
    } else if (responseResultsUseSuccessfulResponse.length == 1) {
      newResponse = new Response(
        responseResultsUseSuccessfulResponse[0].response.body,
        responseResultsUseSuccessfulResponse[0].response,
      )
    } else if (responseResultsUseAnyResponse.length == 1) {
      newResponse = new Response(
        responseResultsUseAnyResponse[0].response.body,
        responseResultsUseAnyResponse[0].response,
      )
    } else {
      newResponse = new Response("An unkown error occurred", {
        status: 500,
      })
    }
  }

  if (isWireformat && newResponse.ok) {
    newResponse.headers.set("Content-Type", "application/dns-message")
  }

  const responseFrom = newResponse.headers.get("CLOUDFLARE-DOH-WORKER-RESPONSE-FROM")
  const resultsResponseCodes = results.map((result) => `${result.host}${result.path}:${result.response.status}`)
  const resultsPossiblyBlocked = responseResultsPossiblyBlocked.map((result) => `${result.host}${result.path}`)
  const resultsBlocked = responseResultsBlocked.map((result) => `${result.host}${result.path}`)

  if (debug) {
    console.log(`endpoint: '${endpoint}'`)
    console.log(`response_from: '${responseFrom}'`)
    console.log(`response_codes: '${resultsResponseCodes}'`)
    console.log(`possibly_blocked_by: '${resultsPossiblyBlocked}'`)
    console.log(`blocked_by: '${resultsBlocked}'`)
  }

  newResponse.headers.append("CLOUDFLARE-DOH-WORKER-RESPONSE-CODES", resultsResponseCodes)
  newResponse.headers.append("CLOUDFLARE-DOH-WORKER-POSSIBLY-BLOCKED-BY", resultsPossiblyBlocked)
  newResponse.headers.append("CLOUDFLARE-DOH-WORKER-BLOCKED-BY", resultsBlocked)

  if (loki.enabled) {
    ctx.waitUntil(sendToLoki(requestTimeStamp, endpoint, question, responseFrom, results, env))
  }

  return newResponse
}
