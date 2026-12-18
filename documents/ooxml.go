package documents

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
)

const (
	maxOOXMLBytes      = 16 << 20
	maxOOXMLEntries    = 256
	maxOOXMLEntryBytes = 4 << 20
)

// DocumentSpec describes an editable Word (.docx) document.
type DocumentSpec struct {
	Title      string   `json:"title"`
	Paragraphs []string `json:"paragraphs"`
}

// DOCXInspection summarizes reopened DOCX content.
type DOCXInspection struct {
	Valid      bool     `json:"valid"`
	Paragraphs []string `json:"paragraphs"`
	FullText   string   `json:"full_text"`
}

// CellSpec represents a single spreadsheet cell.
// When Formula is non-empty, an OOXML <f> formula element is written alongside
// an optional cached numeric Value.
type CellSpec struct {
	Ref     string `json:"ref"`
	Text    string `json:"text,omitempty"`
	Number  string `json:"number,omitempty"`
	Formula string `json:"formula,omitempty"`
}

// RowSpec represents a row of cells in a worksheet.
type RowSpec struct {
	Index int        `json:"index"`
	Cells []CellSpec `json:"cells"`
}

// SheetSpec represents a worksheet inside a workbook.
type SheetSpec struct {
	Name string    `json:"name"`
	Rows []RowSpec `json:"rows"`
}

// WorkbookSpec describes an editable Excel (.xlsx) workbook.
type WorkbookSpec struct {
	Sheets []SheetSpec `json:"sheets"`
}

// XLSXFormulaCell describes a formula reopened from an .xlsx worksheet.
type XLSXFormulaCell struct {
	Sheet       string `json:"sheet"`
	Ref         string `json:"ref"`
	Formula     string `json:"formula"`
	CachedValue string `json:"cached_value,omitempty"`
}

// XLSXInspection summarizes reopened XLSX structure, values, and formulas.
type XLSXInspection struct {
	Valid      bool                         `json:"valid"`
	SheetNames []string                     `json:"sheet_names"`
	Formulas   []XLSXFormulaCell            `json:"formulas"`
	Values     map[string]map[string]string `json:"values"`
}

// SlideSpec represents a single presentation slide.
type SlideSpec struct {
	Title   string   `json:"title"`
	Bullets []string `json:"bullets"`
}

// PresentationSpec describes an editable PowerPoint (.pptx) deck.
type PresentationSpec struct {
	Title  string      `json:"title"`
	Slides []SlideSpec `json:"slides"`
}

// PPTXSlideInfo summarizes a reopened slide.
type PPTXSlideInfo struct {
	Index int      `json:"index"`
	Title string   `json:"title"`
	Texts []string `json:"texts"`
}

// PPTXInspection summarizes reopened PPTX structure and slide text.
type PPTXInspection struct {
	Valid      bool            `json:"valid"`
	SlideCount int             `json:"slide_count"`
	Slides     []PPTXSlideInfo `json:"slides"`
}

// BuildDOCX creates a valid editable OOXML .docx archive.
func BuildDOCX(spec DocumentSpec) ([]byte, error) {
	var body strings.Builder
	body.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	body.WriteString(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>`)
	if t := sanitizeDocumentText(spec.Title); t != "" {
		body.WriteString(`<w:p><w:pPr><w:pStyle w:val="Title"/></w:pPr><w:r><w:t xml:space="preserve">`)
		body.WriteString(xmlEscape(t))
		body.WriteString(`</w:t></w:r></w:p>`)
	}
	for _, p := range spec.Paragraphs {
		clean := sanitizeDocumentText(p)
		body.WriteString(`<w:p><w:r><w:t xml:space="preserve">`)
		body.WriteString(xmlEscape(clean))
		body.WriteString(`</w:t></w:r></w:p>`)
	}
	body.WriteString(`</w:body></w:document>`)

	files := map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
			`</Types>`,
		"_rels/.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>` +
			`</Relationships>`,
		"word/document.xml": body.String(),
	}
	return buildZip(files)
}

// InspectDOCX reopens and verifies an editable .docx archive.
func InspectDOCX(data []byte) (DOCXInspection, error) {
	entries, err := readZipEntries(data)
	if err != nil {
		return DOCXInspection{}, fmt.Errorf("invalid docx archive: %w", err)
	}
	if _, ok := entries["[Content_Types].xml"]; !ok {
		return DOCXInspection{}, errors.New("invalid docx: missing [Content_Types].xml")
	}
	docXML, ok := entries["word/document.xml"]
	if !ok {
		return DOCXInspection{}, errors.New("invalid docx: missing word/document.xml")
	}
	paragraphs, err := parseDOCXParagraphs(docXML)
	if err != nil {
		return DOCXInspection{}, fmt.Errorf("invalid docx xml: %w", err)
	}
	return DOCXInspection{
		Valid:      true,
		Paragraphs: paragraphs,
		FullText:   strings.Join(paragraphs, "\n"),
	}, nil
}

// BuildXLSX creates a valid editable OOXML .xlsx archive preserving cell formulas.
func BuildXLSX(spec WorkbookSpec) ([]byte, error) {
	if len(spec.Sheets) == 0 {
		return nil, errors.New("workbook requires at least one sheet")
	}

	files := make(map[string]string, len(spec.Sheets)+5)
	var contentTypes strings.Builder
	contentTypes.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	contentTypes.WriteString(`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">`)
	contentTypes.WriteString(`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>`)
	contentTypes.WriteString(`<Default Extension="xml" ContentType="application/xml"/>`)
	contentTypes.WriteString(`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>`)

	var workbook strings.Builder
	workbook.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	workbook.WriteString(`<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>`)

	var wbRels strings.Builder
	wbRels.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	wbRels.WriteString(`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)

	for i, sh := range spec.Sheets {
		sheetNum := i + 1
		name := sanitizeDocumentText(sh.Name)
		if name == "" {
			name = fmt.Sprintf("Sheet%d", sheetNum)
		}
		if runes := []rune(name); len(runes) > 31 {
			name = strings.TrimSpace(string(runes[:31]))
			if name == "" {
				name = fmt.Sprintf("Sheet%d", sheetNum)
			}
		}
		part := fmt.Sprintf("xl/worksheets/sheet%d.xml", sheetNum)
		fmt.Fprintf(&contentTypes, `<Override PartName="/%s" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`, part)
		fmt.Fprintf(&workbook, `<sheet name="%s" sheetId="%d" r:id="rId%d"/>`, xmlEscape(name), sheetNum, sheetNum)
		fmt.Fprintf(&wbRels, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>`, sheetNum, sheetNum)

		var ws strings.Builder
		ws.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
		ws.WriteString(`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>`)
		for rIdx, row := range sh.Rows {
			rowNum := row.Index
			if rowNum <= 0 {
				rowNum = rIdx + 1
			}
			fmt.Fprintf(&ws, `<row r="%d">`, rowNum)
			for _, cell := range row.Cells {
				ref := strings.ToUpper(strings.TrimSpace(cell.Ref))
				if ref == "" {
					return nil, errors.New("xlsx cell ref is required")
				}
				formula := strings.TrimPrefix(strings.TrimSpace(sanitizeDocumentText(cell.Formula)), "=")
				switch {
				case formula != "":
					fmt.Fprintf(&ws, `<c r="%s"><f>%s</f>`, xmlEscape(ref), xmlEscape(formula))
					if num := strings.TrimSpace(cell.Number); num != "" {
						fmt.Fprintf(&ws, `<v>%s</v>`, xmlEscape(num))
					}
					ws.WriteString(`</c>`)
				case strings.TrimSpace(cell.Number) != "":
					fmt.Fprintf(&ws, `<c r="%s" t="n"><v>%s</v></c>`, xmlEscape(ref), xmlEscape(strings.TrimSpace(cell.Number)))
				default:
					fmt.Fprintf(&ws, `<c r="%s" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>`, xmlEscape(ref), xmlEscape(sanitizeDocumentText(cell.Text)))
				}
			}
			ws.WriteString(`</row>`)
		}
		ws.WriteString(`</sheetData></worksheet>`)
		files[part] = ws.String()
	}

	contentTypes.WriteString(`</Types>`)
	workbook.WriteString(`</sheets></workbook>`)
	wbRels.WriteString(`</Relationships>`)

	files["[Content_Types].xml"] = contentTypes.String()
	files["_rels/.rels"] = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>` +
		`</Relationships>`
	files["xl/workbook.xml"] = workbook.String()
	files["xl/_rels/workbook.xml.rels"] = wbRels.String()

	return buildZip(files)
}

// InspectXLSX reopens an .xlsx archive and extracts sheet names, cell values, and intact formulas.
func InspectXLSX(data []byte) (XLSXInspection, error) {
	entries, err := readZipEntries(data)
	if err != nil {
		return XLSXInspection{}, fmt.Errorf("invalid xlsx archive: %w", err)
	}
	if _, ok := entries["[Content_Types].xml"]; !ok {
		return XLSXInspection{}, errors.New("invalid xlsx: missing [Content_Types].xml")
	}
	wbRaw, ok := entries["xl/workbook.xml"]
	if !ok {
		return XLSXInspection{}, errors.New("invalid xlsx: missing xl/workbook.xml")
	}
	relsMap := parseRelationships(entries["xl/_rels/workbook.xml.rels"])
	sharedStrings := parseSharedStrings(entries["xl/sharedStrings.xml"])

	type xmlSheet struct {
		Name string `xml:"name,attr"`
		RID  string `xml:"id,attr"`
	}
	type xmlWorkbook struct {
		Sheets []xmlSheet `xml:"sheets>sheet"`
	}
	var wb xmlWorkbook
	if err := xml.Unmarshal(wbRaw, &wb); err != nil {
		return XLSXInspection{}, fmt.Errorf("invalid xlsx workbook xml: %w", err)
	}
	if len(wb.Sheets) == 0 {
		return XLSXInspection{}, errors.New("invalid xlsx: workbook has zero sheets")
	}

	insp := XLSXInspection{
		Valid:      true,
		SheetNames: make([]string, 0, len(wb.Sheets)),
		Values:     make(map[string]map[string]string, len(wb.Sheets)),
	}
	for i, sh := range wb.Sheets {
		insp.SheetNames = append(insp.SheetNames, sh.Name)
		target := relsMap[sh.RID]
		if target == "" {
			target = fmt.Sprintf("worksheets/sheet%d.xml", i+1)
		}
		part := target
		if !strings.HasPrefix(part, "xl/") {
			part = path.Clean("xl/" + strings.TrimPrefix(target, "/"))
		}
		wsRaw, ok := entries[part]
		if !ok {
			return XLSXInspection{}, fmt.Errorf("invalid xlsx: missing worksheet %s", part)
		}
		vals, formulas, err := parseWorksheet(sh.Name, wsRaw, sharedStrings)
		if err != nil {
			return XLSXInspection{}, fmt.Errorf("invalid xlsx worksheet %s: %w", sh.Name, err)
		}
		insp.Values[sh.Name] = vals
		insp.Formulas = append(insp.Formulas, formulas...)
	}
	return insp, nil
}

// BuildPPTX creates a valid editable OOXML .pptx presentation archive.
func BuildPPTX(spec PresentationSpec) ([]byte, error) {
	if len(spec.Slides) == 0 {
		return nil, errors.New("presentation requires at least one slide")
	}
	files := make(map[string]string, len(spec.Slides)*2+8)

	var contentTypes strings.Builder
	contentTypes.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	contentTypes.WriteString(`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">`)
	contentTypes.WriteString(`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>`)
	contentTypes.WriteString(`<Default Extension="xml" ContentType="application/xml"/>`)
	contentTypes.WriteString(`<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>`)
	contentTypes.WriteString(`<Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/>`)
	contentTypes.WriteString(`<Override PartName="/ppt/slideLayouts/slideLayout1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/>`)

	var pres strings.Builder
	pres.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	pres.WriteString(`<p:presentation xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">`)
	pres.WriteString(`<p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId1"/></p:sldMasterIdLst><p:sldIdLst>`)

	var presRels strings.Builder
	presRels.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	presRels.WriteString(`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)
	presRels.WriteString(`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="slideMasters/slideMaster1.xml"/>`)

	for i, slide := range spec.Slides {
		slideNum := i + 1
		relID := fmt.Sprintf("rId%d", slideNum+1)
		part := fmt.Sprintf("ppt/slides/slide%d.xml", slideNum)
		fmt.Fprintf(&contentTypes, `<Override PartName="/%s" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>`, part)
		fmt.Fprintf(&pres, `<p:sldId id="%d" r:id="%s"/>`, 255+slideNum, relID)
		fmt.Fprintf(&presRels, `<Relationship Id="%s" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide%d.xml"/>`, relID, slideNum)

		files[part] = buildSlideXML(slide)
		files[fmt.Sprintf("ppt/slides/_rels/slide%d.xml.rels", slideNum)] =
			`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
				`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
				`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>` +
				`</Relationships>`
	}

	contentTypes.WriteString(`</Types>`)
	pres.WriteString(`</p:sldIdLst><p:sldSz cx="9144000" cy="6858000" type="screen4x3"/><p:notesSz cx="6858000" cy="9144000"/></p:presentation>`)
	presRels.WriteString(`</Relationships>`)

	files["[Content_Types].xml"] = contentTypes.String()
	files["_rels/.rels"] = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>` +
		`</Relationships>`
	files["ppt/presentation.xml"] = pres.String()
	files["ppt/_rels/presentation.xml.rels"] = presRels.String()
	files["ppt/slideMasters/slideMaster1.xml"] = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<p:sldMaster xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">` +
		`<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>` +
		`<p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/></p:sldLayoutIdLst></p:sldMaster>`
	files["ppt/slideMasters/_rels/slideMaster1.xml.rels"] = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>` +
		`</Relationships>`
	files["ppt/slideLayouts/slideLayout1.xml"] = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<p:sldLayout xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" type="title">` +
		`<p:cSld name="Title Slide"><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld></p:sldLayout>`

	return buildZip(files)
}

func buildSlideXML(slide SlideSpec) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	b.WriteString(`<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">`)
	b.WriteString(`<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>`)
	b.WriteString(`<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/>`)
	b.WriteString(`<a:p><a:r><a:t>`)
	b.WriteString(xmlEscape(sanitizeDocumentText(slide.Title)))
	b.WriteString(`</a:t></a:r></a:p></p:txBody></p:sp>`)

	b.WriteString(`<p:sp><p:nvSpPr><p:cNvPr id="3" name="Content"/><p:cNvSpPr/><p:nvPr><p:ph idx="1"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/>`)
	for _, bullet := range slide.Bullets {
		b.WriteString(`<a:p><a:r><a:t>`)
		b.WriteString(xmlEscape(sanitizeDocumentText(bullet)))
		b.WriteString(`</a:t></a:r></a:p>`)
	}
	if len(slide.Bullets) == 0 {
		b.WriteString(`<a:p><a:r><a:t></a:t></a:r></a:p>`)
	}
	b.WriteString(`</p:txBody></p:sp></p:spTree></p:cSld></p:sld>`)
	return b.String()
}

// InspectPPTX reopens and verifies an editable .pptx presentation archive.
func InspectPPTX(data []byte) (PPTXInspection, error) {
	entries, err := readZipEntries(data)
	if err != nil {
		return PPTXInspection{}, fmt.Errorf("invalid pptx archive: %w", err)
	}
	if _, ok := entries["[Content_Types].xml"]; !ok {
		return PPTXInspection{}, errors.New("invalid pptx: missing [Content_Types].xml")
	}
	presRaw, ok := entries["ppt/presentation.xml"]
	if !ok {
		return PPTXInspection{}, errors.New("invalid pptx: missing ppt/presentation.xml")
	}
	relsMap := parseRelationships(entries["ppt/_rels/presentation.xml.rels"])

	type xmlSldID struct {
		RID string `xml:"id,attr"`
	}
	type xmlPres struct {
		SlideIDs []xmlSldID `xml:"sldIdLst>sldId"`
	}
	var pres xmlPres
	if err := xml.Unmarshal(presRaw, &pres); err != nil {
		return PPTXInspection{}, fmt.Errorf("invalid pptx presentation xml: %w", err)
	}
	if len(pres.SlideIDs) == 0 {
		return PPTXInspection{}, errors.New("invalid pptx: presentation has zero slides")
	}

	slides := make([]PPTXSlideInfo, 0, len(pres.SlideIDs))
	for i, sid := range pres.SlideIDs {
		target := relsMap[sid.RID]
		if target == "" {
			target = fmt.Sprintf("slides/slide%d.xml", i+1)
		}
		part := target
		if !strings.HasPrefix(part, "ppt/") {
			part = path.Clean("ppt/" + strings.TrimPrefix(target, "/"))
		}
		rawSlide, ok := entries[part]
		if !ok {
			return PPTXInspection{}, fmt.Errorf("invalid pptx: missing slide %s", part)
		}
		texts, err := parseSlideTexts(rawSlide)
		if err != nil {
			return PPTXInspection{}, fmt.Errorf("invalid pptx slide %d xml: %w", i+1, err)
		}
		title := ""
		if len(texts) > 0 {
			title = texts[0]
		}
		slides = append(slides, PPTXSlideInfo{
			Index: i + 1,
			Title: title,
			Texts: texts,
		})
	}
	return PPTXInspection{
		Valid:      true,
		SlideCount: len(slides),
		Slides:     slides,
	}, nil
}

func buildZip(files map[string]string) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, name := range keys {
		w, err := zw.Create(name)
		if err != nil {
			_ = zw.Close()
			return nil, err
		}
		if _, err := io.WriteString(w, files[name]); err != nil {
			_ = zw.Close()
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func readZipEntries(data []byte) (map[string][]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty archive")
	}
	if len(data) > maxOOXMLBytes {
		return nil, fmt.Errorf("archive exceeds max size (%d bytes)", maxOOXMLBytes)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	if len(zr.File) > maxOOXMLEntries {
		return nil, fmt.Errorf("archive exceeds max entries (%d)", maxOOXMLEntries)
	}
	out := make(map[string][]byte, len(zr.File))
	var totalBytes int64
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		content, readErr := io.ReadAll(io.LimitReader(rc, maxOOXMLEntryBytes+1))
		closeErr := rc.Close()
		if readErr != nil {
			return nil, readErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if len(content) > maxOOXMLEntryBytes {
			return nil, fmt.Errorf("archive entry %q exceeds size limit", f.Name)
		}
		totalBytes += int64(len(content))
		if totalBytes > maxOOXMLBytes {
			return nil, errors.New("decompressed archive exceeds total size limit")
		}
		out[f.Name] = content
	}
	return out, nil
}

func parseDOCXParagraphs(raw []byte) ([]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var paragraphs []string
	var cur strings.Builder
	inP := false
	inT := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "p":
				inP = true
				cur.Reset()
			case "t":
				if inP {
					inT = true
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t":
				inT = false
			case "p":
				if inP {
					if s := strings.TrimSpace(cur.String()); s != "" {
						paragraphs = append(paragraphs, s)
					}
					inP = false
				}
			}
		case xml.CharData:
			if inP && inT {
				cur.Write(t)
			}
		}
	}
	return paragraphs, nil
}

func parseRelationships(raw []byte) map[string]string {
	out := map[string]string{}
	if len(raw) == 0 {
		return out
	}
	type rel struct {
		ID     string `xml:"Id,attr"`
		Target string `xml:"Target,attr"`
	}
	type rels struct {
		Items []rel `xml:"Relationship"`
	}
	var parsed rels
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return out
	}
	for _, r := range parsed.Items {
		out[r.ID] = r.Target
	}
	return out
}

func parseSharedStrings(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	type xmlSI struct {
		T  string `xml:"t"`
		Rs []struct {
			T string `xml:"t"`
		} `xml:"r"`
	}
	type xmlSST struct {
		Items []xmlSI `xml:"si"`
	}
	var sst xmlSST
	if err := xml.Unmarshal(raw, &sst); err != nil {
		return nil
	}
	out := make([]string, 0, len(sst.Items))
	for _, si := range sst.Items {
		if len(si.Rs) > 0 {
			var b strings.Builder
			for _, r := range si.Rs {
				b.WriteString(r.T)
			}
			out = append(out, b.String())
		} else {
			out = append(out, si.T)
		}
	}
	return out
}

func parseWorksheet(sheetName string, raw []byte, sharedStrings []string) (map[string]string, []XLSXFormulaCell, error) {
	type xmlInlineStr struct {
		T string `xml:"t"`
	}
	type xmlCell struct {
		Ref     string        `xml:"r,attr"`
		Type    string        `xml:"t,attr"`
		Formula string        `xml:"f"`
		Value   string        `xml:"v"`
		Inline  *xmlInlineStr `xml:"is"`
	}
	type xmlRow struct {
		Cells []xmlCell `xml:"c"`
	}
	type xmlWorksheet struct {
		Rows []xmlRow `xml:"sheetData>row"`
	}
	var ws xmlWorksheet
	if err := xml.Unmarshal(raw, &ws); err != nil {
		return nil, nil, err
	}
	vals := make(map[string]string)
	var formulas []XLSXFormulaCell
	for _, row := range ws.Rows {
		for _, c := range row.Cells {
			ref := strings.ToUpper(strings.TrimSpace(c.Ref))
			if ref == "" {
				continue
			}
			val := c.Value
			switch c.Type {
			case "inlineStr":
				if c.Inline != nil {
					val = c.Inline.T
				}
			case "s":
				if idx, err := strconv.Atoi(strings.TrimSpace(c.Value)); err == nil && idx >= 0 && idx < len(sharedStrings) {
					val = sharedStrings[idx]
				}
			}
			if strings.TrimSpace(c.Formula) != "" {
				formulas = append(formulas, XLSXFormulaCell{
					Sheet:       sheetName,
					Ref:         ref,
					Formula:     strings.TrimSpace(c.Formula),
					CachedValue: strings.TrimSpace(val),
				})
			}
			vals[ref] = val
		}
	}
	return vals, formulas, nil
}

func parseSlideTexts(raw []byte) ([]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var texts []string
	var cur strings.Builder
	inP := false
	inT := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "p":
				inP = true
				cur.Reset()
			case "t":
				if inP {
					inT = true
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t":
				inT = false
			case "p":
				if inP {
					if s := strings.TrimSpace(cur.String()); s != "" {
						texts = append(texts, s)
					}
					inP = false
				}
			}
		case xml.CharData:
			if inP && inT {
				cur.Write(t)
			}
		}
	}
	return texts, nil
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
