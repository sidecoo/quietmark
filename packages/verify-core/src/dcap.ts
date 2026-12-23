/**
 * Pure-JavaScript Intel TDX DCAP cryptographic verifier powered by @phala/dcap-qvl.
 * Verifies the Intel Production Root CA -> PCK certificate chain -> CRLs -> QE Report ECDSA-P256
 * signature -> QE Identity policy -> Attestation Key binding -> Quote ECDSA-P256 signature ->
 * Platform & TDX Module TCB status in both Node.js and strict-CSP browsers (zero WASM).
 */
import dcap, {
  type Collateral,
  type Quote as DcapQuote,
  type TDReport10,
  type TDReport15,
  type TDReport15Ex,
} from "@phala/dcap-qvl";

export const DEFAULT_DCAP_PCCS_URL = dcap.PHALA_PCCS_URL;

export interface DcapVerificationResult {
  ok: boolean;
  tcbStatus: string | null;
  advisoryIds: string[];
  fmspc: string | null;
  quoteVersion: number | null;
  reportType: string | null;
  mrTdHex: string | null;
  reportDataHex: string | null;
  pccsHost: string;
  elapsedMs: number;
  detail: string;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

function extractTd10Base(report: DcapQuote["report"]): TDReport10 | null {
  if (report.type === "td10") return report.data as TDReport10;
  if (report.type === "td15") return (report.data as TDReport15).base;
  if (report.type === "td15ex") return (report.data as TDReport15Ex).base.base;
  return null;
}

export interface VerifyTdxQuoteDcapOptions {
  /** Expected 64-byte (128 hex chars) report_data bound into the TDX quote. */
  expectedReportDataHex?: string;
  /** PCCS base URL (defaults to Phala public CORS-enabled PCCS https://pccs.phala.network). */
  pccsUrl?: string;
  /** Optional pre-fetched collateral (enables deterministic offline verification & unit tests). */
  collateral?: Collateral;
  /** Override verification Unix timestamp in seconds (used with pre-fetched collateral in tests). */
  nowSecs?: number;
  /** Whole-operation collateral fetch timeout in ms (default 20,000). */
  timeoutMs?: number;
}

/**
 * Cryptographically verifies a raw Intel TDX v4/v5 DCAP quote against Intel's Production Root CA.
 * Fail-closed: any network, parsing, certificate-chain, signature, TCB, or report_data mismatch
 * returns `{ ok: false, ... }` with a concrete error detail.
 */
export async function verifyTdxQuoteDcap(
  quoteBytes: Uint8Array,
  options: VerifyTdxQuoteDcapOptions = {},
): Promise<DcapVerificationResult> {
  const pccsUrl = (options.pccsUrl ?? DEFAULT_DCAP_PCCS_URL).trim();
  let pccsHost = pccsUrl;
  try {
    pccsHost = new URL(pccsUrl).host;
  } catch {
    // keep raw string
  }

  const t0 = Date.now();
  try {
    const parsed = dcap.Quote.parse(quoteBytes);
    const quoteVersion = parsed.header.version;
    const reportType = parsed.report.type;

    if (parsed.header.isSgx()) {
      return {
        ok: false,
        tcbStatus: null,
        advisoryIds: [],
        fmspc: null,
        quoteVersion,
        reportType,
        mrTdHex: null,
        reportDataHex: null,
        pccsHost,
        elapsedMs: Date.now() - t0,
        detail: "Quote TEE type is SGX, expected Intel TDX.",
      };
    }

    let fmspc: string | null = null;
    try {
      fmspc = bytesToHex(dcap.intel.getFmspc(parsed)).toUpperCase();
    } catch {
      fmspc = null;
    }

    const collateral =
      options.collateral ??
      (await dcap.getCollateral(pccsUrl, quoteBytes, {
        timeoutMs: options.timeoutMs ?? 20_000,
      }));

    const nowSecs = options.nowSecs ?? Math.floor(Date.now() / 1000);
    const verifier = dcap.QuoteVerifier.newProd();
    const verified = verifier.verify(quoteBytes, collateral, nowSecs);

    const td10 = extractTd10Base(verified.report);
    if (!td10) {
      return {
        ok: false,
        tcbStatus: verified.status,
        advisoryIds: [...verified.advisory_ids],
        fmspc,
        quoteVersion,
        reportType,
        mrTdHex: null,
        reportDataHex: null,
        pccsHost,
        elapsedMs: Date.now() - t0,
        detail: `Verified quote is not a TDX TD report (type=${verified.report.type}).`,
      };
    }

    const reportDataHex = bytesToHex(td10.reportData);
    const mrTdHex = bytesToHex(td10.mrTd);
    const elapsedMs = Date.now() - t0;

    if (options.expectedReportDataHex) {
      const expected = options.expectedReportDataHex.replace(/^0x/i, "").toLowerCase();
      if (reportDataHex.toLowerCase() !== expected) {
        return {
          ok: false,
          tcbStatus: verified.status,
          advisoryIds: [...verified.advisory_ids],
          fmspc,
          quoteVersion,
          reportType,
          mrTdHex,
          reportDataHex,
          pccsHost,
          elapsedMs,
          detail: `Verified DCAP quote report_data mismatch (${reportDataHex.slice(0, 16)}… != expected ${expected.slice(0, 16)}…).`,
        };
      }
    }

    const advNote =
      verified.advisory_ids.length > 0 ? `, advisories=[${verified.advisory_ids.join(",")}]` : ", advisories=0";
    const fmspcNote = fmspc ? `, FMSPC=${fmspc}` : "";

    return {
      ok: true,
      tcbStatus: verified.status,
      advisoryIds: [...verified.advisory_ids],
      fmspc,
      quoteVersion,
      reportType,
      mrTdHex,
      reportDataHex,
      pccsHost,
      elapsedMs,
      detail: `Intel Production Root CA -> PCK cert chain -> CRLs -> QE Report -> ECDSA-P256 TDX v${quoteVersion} signature verified via @phala/dcap-qvl (TCB=${verified.status}${advNote}${fmspcNote}, ${elapsedMs} ms, PCCS=${options.collateral ? "embedded-collateral" : pccsHost}).`,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      tcbStatus: null,
      advisoryIds: [],
      fmspc: null,
      quoteVersion: null,
      reportType: null,
      mrTdHex: null,
      reportDataHex: null,
      pccsHost,
      elapsedMs: Date.now() - t0,
      detail: `Intel DCAP verification failed via @phala/dcap-qvl (${pccsHost}): ${msg}`,
    };
  }
}

export { dcap };
