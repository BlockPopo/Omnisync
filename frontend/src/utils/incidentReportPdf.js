import { createElement } from 'react'
import { flushSync } from 'react-dom'
import { createRoot } from 'react-dom/client'
import { toCanvas } from 'html-to-image'
import { jsPDF } from 'jspdf'
import IncidentReportDocument from '../components/IncidentReportDocument.jsx'
import { buildReportFileName } from './briefing.js'

const A4_WIDTH_MM = 210
const A4_HEIGHT_MM = 297
const PAGE_MARGIN_TOP_MM = 12
const PAGE_MARGIN_BOTTOM_MM = 16
const FOOTER_BASELINE_FROM_BOTTOM_MM = 8
const FOOTER_FONT_SIZE_PT = 8
const FOOTER_TEXT_RGB = [100, 116, 139]
const FOOTER_RULE_RGB = [203, 213, 225]

const PREFERRED_RENDER_SCALE = 2
const MAX_CANVAS_HEIGHT_PX = 16_000
const MIN_PAGE_SLICE_PX = 40
const PAGE_BREAK_SELECTOR = '[data-pdf-break]'
const OFFSCREEN_STAGE_CLASS = 'pointer-events-none fixed left-[-10000px] top-0'
const WHITE = '#ffffff'

/** Renders the white report template outside the viewport so the dark UI is never captured. */
function mountOffscreenReport(reportProps) {
  const stage = document.createElement('div')
  stage.className = OFFSCREEN_STAGE_CLASS
  stage.setAttribute('aria-hidden', 'true')
  document.body.appendChild(stage)

  const root = createRoot(stage)
  flushSync(() => root.render(createElement(IncidentReportDocument, reportProps)))

  return {
    reportElement: stage.firstElementChild,
    dispose: () => {
      root.unmount()
      stage.remove()
    },
  }
}

function collectBreakOffsets(reportElement) {
  const reportTop = reportElement.getBoundingClientRect().top
  return [...reportElement.querySelectorAll(PAGE_BREAK_SELECTOR)]
    .map((block) => Math.floor(block.getBoundingClientRect().top - reportTop))
    .filter((offset) => offset > 0)
    .sort((a, b) => a - b)
}

/** Fills each page with as many whole blocks as fit; only a block taller than a page is cut mid-way. */
function planPageSlices(totalHeight, pageHeight, breakOffsets) {
  const slices = []
  let start = 0
  while (start < totalHeight - 1) {
    const limit = start + pageHeight
    const end =
      limit >= totalHeight
        ? totalHeight
        : (breakOffsets.findLast((offset) => offset > start + MIN_PAGE_SLICE_PX && offset <= limit) ?? limit)
    slices.push({ start, end })
    start = end
  }
  return slices
}

function cropCanvas(source, startPx, endPx) {
  const page = document.createElement('canvas')
  page.width = source.width
  page.height = Math.max(1, endPx - startPx)
  const context = page.getContext('2d')
  context.fillStyle = WHITE
  context.fillRect(0, 0, page.width, page.height)
  context.drawImage(source, 0, startPx, source.width, page.height, 0, 0, page.width, page.height)
  return page
}

function toAscii(text) {
  return String(text ?? '').replace(/[^\x20-\x7E]/g, '?')
}

function stampFooters(pdf, attackerIp, sideMarginMm) {
  const pageCount = pdf.getNumberOfPages()
  const baselineY = A4_HEIGHT_MM - FOOTER_BASELINE_FROM_BOTTOM_MM
  const ruleY = baselineY - 4

  for (let pageNumber = 1; pageNumber <= pageCount; pageNumber += 1) {
    pdf.setPage(pageNumber)
    pdf.setDrawColor(...FOOTER_RULE_RGB)
    pdf.setLineWidth(0.2)
    pdf.line(sideMarginMm, ruleY, A4_WIDTH_MM - sideMarginMm, ruleY)
    pdf.setFont('helvetica', 'normal')
    pdf.setFontSize(FOOTER_FONT_SIZE_PT)
    pdf.setTextColor(...FOOTER_TEXT_RGB)
    pdf.text(`OmniSync Incident Report | ${toAscii(attackerIp)} | CONFIDENTIAL`, sideMarginMm, baselineY)
    pdf.text(`Page ${pageNumber} / ${pageCount}`, A4_WIDTH_MM - sideMarginMm, baselineY, { align: 'right' })
  }
}

async function renderReportToPdf(reportElement, attackerIp) {
  await document.fonts?.ready

  const widthPx = reportElement.offsetWidth
  const heightPx = reportElement.offsetHeight
  const mmPerPx = A4_WIDTH_MM / widthPx
  const pageHeightPx = (A4_HEIGHT_MM - PAGE_MARGIN_TOP_MM - PAGE_MARGIN_BOTTOM_MM) / mmPerPx
  const sideMarginMm = parseFloat(getComputedStyle(reportElement).paddingLeft) * mmPerPx
  const scale = Math.max(1, Math.min(PREFERRED_RENDER_SCALE, Math.floor(MAX_CANVAS_HEIGHT_PX / heightPx)))
  const slices = planPageSlices(heightPx, pageHeightPx, collectBreakOffsets(reportElement))

  const fullCanvas = await toCanvas(reportElement, { pixelRatio: scale, backgroundColor: WHITE, skipFonts: true })
  const pdf = new jsPDF({ unit: 'mm', format: 'a4', orientation: 'portrait', compress: true })
  pdf.setProperties({
    title: `OmniSync Incident Report ${toAscii(attackerIp)}`,
    subject: 'Security Incident Analysis Report',
    creator: 'OmniSync SOC Dashboard',
  })

  slices.forEach(({ start, end }, index) => {
    if (index > 0) pdf.addPage()
    const pageCanvas = cropCanvas(fullCanvas, Math.round(start * scale), Math.round(end * scale))
    pdf.addImage(pageCanvas, 'PNG', 0, PAGE_MARGIN_TOP_MM, A4_WIDTH_MM, (end - start) * mmPerPx, undefined, 'FAST')
  })
  stampFooters(pdf, attackerIp, sideMarginMm)

  return pdf
}

/**
 * Builds the executive incident report from a completed AI briefing and saves it as
 * `OmniSync_Incident_Report_<ip>_<YYYYMMDD-HHmmss>_<event-id>.pdf`. Resolves with the file name.
 */
export async function downloadIncidentReportPdf(reportProps) {
  const { Source_IP: attackerIp, Event_ID: eventId } = reportProps.log
  const generatedAt = new Date()
  const { reportElement, dispose } = mountOffscreenReport({ ...reportProps, generatedAt })
  try {
    const pdf = await renderReportToPdf(reportElement, attackerIp)
    const fileName = buildReportFileName({ attackerIp, eventId, generatedAt })
    pdf.save(fileName)
    return fileName
  } finally {
    dispose()
  }
}
