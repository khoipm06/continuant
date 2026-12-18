// Package documents builds, exports, and verifies editable Office formats (DOCX, XLSX, PPTX) and PDFs.
package documents

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	maxPDFInputBytes       = 16 << 20
	maxPDFStreamBytes      = 4 << 20
	maxPDFStreams          = 256
	maxPDFTotalStreamBytes = 16 << 20
	maxPDFToolStderrBytes  = 64 * 1024
	pdfLinesPerPage        = 44
	pdfMaxLineChars        = 88
	pdfToolTimeout         = 10 * time.Second
)

var errPDFStreamLimitExceeded = errors.New("pdf decompressed stream exceeds size limit")

// PDFPageText holds extracted text for a single PDF page.
type PDFPageText struct {
	Page int    `json:"page"`
	Text string `json:"text"`
}

// PDFInspection summarizes structural checks and extracted text from a PDF.
type PDFInspection struct {
	Valid        bool          `json:"valid"`
	Version      string        `json:"version"`
	PageCount    int           `json:"page_count"`
	Pages        []PDFPageText `json:"pages"`
	FullText     string        `json:"full_text"`
	ToolVerified bool          `json:"tool_verified"`
	ToolEngine   string        `json:"tool_engine,omitempty"`
}

// PDFMatch is a search hit inside a PDF document.
type PDFMatch struct {
	Page    int    `json:"page"`
	Snippet string `json:"snippet"`
	Count   int    `json:"count"`
}

// PDFToolCapabilities reports host PDF inspection binary availability.
type PDFToolCapabilities struct {
	PDFToTextPath string `json:"pdftotext_path,omitempty"`
	PDFInfoPath   string `json:"pdfinfo_path,omitempty"`
	Available     bool   `json:"available"`
}

// ProbePDFTools checks whether pdftotext and pdfinfo are installed on PATH.
func ProbePDFTools() PDFToolCapabilities {
	textPath, _ := exec.LookPath("pdftotext")
	infoPath, _ := exec.LookPath("pdfinfo")
	return PDFToolCapabilities{
		PDFToTextPath: textPath,
		PDFInfoPath:   infoPath,
		Available:     textPath != "" || infoPath != "",
	}
}

// BuildPDF generates a standards-compliant PDF 1.4 document with Type1 Helvetica
// text, automatic pagination, valid xref offsets, and %%EOF trailer.
func BuildPDF(title string, sections []string) ([]byte, error) {
	lines := make([]string, 0, len(sections)*2+4)
	cleanTitle := pdfSanitizeASCII(title)
	if cleanTitle != "" {
		lines = append(lines, cleanTitle)
		lines = append(lines, strings.Repeat("=", min(len(cleanTitle), 72)))
		lines = append(lines, "")
	}
	for _, sec := range sections {
		for _, rawLine := range strings.Split(strings.ReplaceAll(sec, "\r\n", "\n"), "\n") {
			clean := pdfSanitizeASCII(rawLine)
			if clean == "" {
				lines = append(lines, "")
				continue
			}
			lines = append(lines, wrapLine(clean, pdfMaxLineChars)...)
		}
		lines = append(lines, "")
	}
	if len(lines) == 0 {
		lines = []string{"(empty document)"}
	}

	var pages [][]string
	for i := 0; i < len(lines); i += pdfLinesPerPage {
		end := min(i+pdfLinesPerPage, len(lines))
		pages = append(pages, lines[i:end])
	}

	// Object numbers:
	// 1: Catalog
	// 2: Pages
	// 3: Font (Helvetica)
	// For page i (0-based):
	//   pageObj = 4 + i*2
	//   contentObj = 5 + i*2
	numPages := len(pages)
	totalObjs := 3 + numPages*2
	offsets := make([]int, totalObjs+1)

	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")

	writeObj := func(id int, body string) {
		offsets[id] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", id, body)
	}

	writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>")

	var kids strings.Builder
	for i := 0; i < numPages; i++ {
		if i > 0 {
			kids.WriteByte(' ')
		}
		fmt.Fprintf(&kids, "%d 0 R", 4+i*2)
	}
	writeObj(2, fmt.Sprintf("<< /Type /Pages /Kids [ %s ] /Count %d >>", kids.String(), numPages))
	writeObj(3, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

	for i, pageLines := range pages {
		pageObj := 4 + i*2
		contentObj := 5 + i*2
		writeObj(pageObj, fmt.Sprintf(
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>",
			contentObj,
		))

		var stream bytes.Buffer
		stream.WriteString("BT\n/F1 11 Tf\n14 TL\n50 742 Td\n")
		for idx, line := range pageLines {
			if idx > 0 {
				stream.WriteString("T*\n")
			}
			if line == "" {
				stream.WriteString("() Tj\n")
			} else {
				fmt.Fprintf(&stream, "(%s) Tj\n", pdfEscapeString(line))
			}
		}
		stream.WriteString("ET\n")
		writeObj(contentObj, fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", stream.Len(), stream.String()))
	}

	xrefPos := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", totalObjs+1)
	buf.WriteString("0000000000 65535 f \n")
	for id := 1; id <= totalObjs; id++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[id])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", totalObjs+1, xrefPos)

	return buf.Bytes(), nil
}

// InspectPDF parses and validates a PDF byte slice and extracts its readable text.
func InspectPDF(data []byte) (PDFInspection, error) {
	if len(data) == 0 {
		return PDFInspection{}, errors.New("empty pdf data")
	}
	if len(data) > maxPDFInputBytes {
		return PDFInspection{}, fmt.Errorf("pdf exceeds maximum size (%d bytes)", maxPDFInputBytes)
	}
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		return PDFInspection{}, errors.New("invalid pdf: missing %PDF- header")
	}
	if !bytes.Contains(data, []byte("%%EOF")) {
		return PDFInspection{}, errors.New("invalid pdf: missing %%EOF marker")
	}
	if !bytes.Contains(data, []byte("xref")) && !bytes.Contains(data, []byte("/XRef")) {
		return PDFInspection{}, errors.New("invalid pdf: missing xref table")
	}

	version := ""
	if nl := bytes.IndexAny(data[:min(len(data), 32)], "\r\n"); nl > 5 {
		version = strings.TrimSpace(string(data[5:nl]))
	}

	pageCount := countPDFPages(data)
	streams, err := extractPDFStreams(data)
	if err != nil {
		return PDFInspection{}, err
	}
	pages := make([]PDFPageText, 0, len(streams))
	var full strings.Builder
	for _, st := range streams {
		text := extractPDFTextOperators(st)
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		pages = append(pages, PDFPageText{
			Page: len(pages) + 1,
			Text: text,
		})
		if full.Len() > 0 {
			full.WriteByte('\n')
		}
		full.WriteString(text)
	}
	if pageCount == 0 && len(pages) > 0 {
		pageCount = len(pages)
	}
	if pageCount == 0 {
		return PDFInspection{}, errors.New("invalid pdf: zero pages detected")
	}

	return PDFInspection{
		Valid:     true,
		Version:   version,
		PageCount: pageCount,
		Pages:     pages,
		FullText:  full.String(),
	}, nil
}

// VerifyPDFWithTools cross-verifies a PDF file on disk with pdfinfo/pdftotext when available.
func VerifyPDFWithTools(ctx context.Context, path string) (verified bool, engine string, extracted string, err error) {
	caps := ProbePDFTools()
	if !caps.Available {
		return false, "", "", nil
	}
	cleanPath, err := filepath.Abs(path)
	if err != nil {
		return false, "", "", err
	}
	fi, err := os.Lstat(cleanPath)
	if err != nil {
		return false, "", "", err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxPDFInputBytes {
		return false, "", "", errors.New("pdf path must be a regular file within size limits")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tctx, cancel := context.WithTimeout(ctx, pdfToolTimeout)
	defer cancel()

	var engines []string
	if caps.PDFInfoPath != "" {
		cmd := exec.CommandContext(tctx, caps.PDFInfoPath, "--", cleanPath)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C"}
		out, runErr := runBoundedOutput(cmd, 64*1024)
		if runErr != nil {
			return false, "pdfinfo", "", fmt.Errorf("pdfinfo failed: %w (%s)", runErr, strings.TrimSpace(string(out)))
		}
		if !strings.Contains(string(out), "Pages:") {
			return false, "pdfinfo", "", errors.New("pdfinfo did not report page count")
		}
		engines = append(engines, "pdfinfo")
	}
	if caps.PDFToTextPath != "" {
		cmd := exec.CommandContext(tctx, caps.PDFToTextPath, "--", cleanPath, "-")
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C"}
		out, runErr := runBoundedOutput(cmd, maxPDFStreamBytes)
		if runErr != nil {
			return false, "pdftotext", "", fmt.Errorf("pdftotext failed: %w", runErr)
		}
		extracted = strings.TrimSpace(string(out))
		engines = append(engines, "pdftotext")
	}
	return len(engines) > 0, strings.Join(engines, "+"), extracted, nil
}

// SearchPDF searches a PDF byte slice for query terms (case-insensitive) and returns page-scoped snippets.
// Exact phrase matches take priority; for multi-word queries, pages matching all terms (<=2 words) or
// at least 2 distinct query terms (>2 words) are returned.
func SearchPDF(data []byte, query string) ([]PDFMatch, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil, errors.New("search query is required")
	}
	insp, err := InspectPDF(data)
	if err != nil {
		return nil, err
	}
	rawTerms := strings.Fields(q)
	terms := make([]string, 0, len(rawTerms))
	seenTerm := map[string]struct{}{}
	for _, t := range rawTerms {
		if _, dup := seenTerm[t]; !dup {
			seenTerm[t] = struct{}{}
			terms = append(terms, t)
		}
	}
	minDistinct := len(terms)
	if len(terms) > 2 {
		minDistinct = 2
	}

	var matches []PDFMatch
	for _, page := range insp.Pages {
		lower := strings.ToLower(page.Text)
		count := 0
		firstIdx := -1
		if idx := strings.Index(lower, q); idx >= 0 {
			count = strings.Count(lower, q)
			firstIdx = idx
		} else {
			distinctMatched := 0
			for _, term := range terms {
				idx := strings.Index(lower, term)
				if idx >= 0 {
					distinctMatched++
					count += strings.Count(lower, term)
					if firstIdx < 0 || idx < firstIdx {
						firstIdx = idx
					}
				}
			}
			if distinctMatched < minDistinct {
				continue
			}
		}
		if count > 0 {
			matches = append(matches, PDFMatch{
				Page:    page.Page,
				Snippet: excerptAround(page.Text, firstIdx, 180),
				Count:   count,
			})
		}
	}
	return matches, nil
}

func runBoundedOutput(cmd *exec.Cmd, limit int64) ([]byte, error) {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	var (
		outBytes []byte
		errBytes []byte
		outErr   error
		errErr   error
		wg       sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		outBytes, outErr = readBoundedAndDrain(stdout, limit)
	}()
	go func() {
		defer wg.Done()
		errBytes, errErr = readBoundedAndDrain(stderr, maxPDFToolStderrBytes)
	}()
	wg.Wait()

	waitErr := cmd.Wait()
	if outErr != nil {
		return outBytes, outErr
	}
	if waitErr != nil {
		if len(errBytes) > 0 {
			return append(outBytes, errBytes...), waitErr
		}
		return outBytes, waitErr
	}
	if errErr != nil {
		return outBytes, errErr
	}
	return outBytes, nil
}

func readBoundedAndDrain(r io.Reader, limit int64) ([]byte, error) {
	if limit < 0 {
		limit = 0
	}
	buf, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return buf, err
	}
	if _, drainErr := io.Copy(io.Discard, r); drainErr != nil {
		return buf, drainErr
	}
	return buf, nil
}

func countPDFPages(data []byte) int {
	count := 0
	needle := []byte("/Type")
	pos := 0
	for {
		idx := bytes.Index(data[pos:], needle)
		if idx < 0 {
			break
		}
		i := pos + idx + len(needle)
		for i < len(data) && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n') {
			i++
		}
		if bytes.HasPrefix(data[i:], []byte("/Page")) {
			after := i + len("/Page")
			if after >= len(data) || !isPDFNameChar(data[after]) {
				count++
			}
		}
		pos = i
	}
	return count
}

func isPDFNameChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func extractPDFStreams(data []byte) ([][]byte, error) {
	var (
		streams     [][]byte
		streamCount int
		totalBytes  int64
	)
	pos := 0
	for pos < len(data) {
		sIdx := bytes.Index(data[pos:], []byte("stream"))
		if sIdx < 0 {
			break
		}
		absStart := pos + sIdx
		// Ensure "stream" is not part of "endstream".
		if absStart >= 3 && bytes.Equal(data[absStart-3:absStart], []byte("end")) {
			pos = absStart + 6
			continue
		}
		after := absStart + 6
		if after < len(data) && data[after] == '\r' && after+1 < len(data) && data[after+1] == '\n' {
			after += 2
		} else if after < len(data) && (data[after] == '\n' || data[after] == '\r') {
			after++
		} else {
			pos = after
			continue
		}
		eIdx := bytes.Index(data[after:], []byte("endstream"))
		if eIdx < 0 {
			break
		}
		if streamCount >= maxPDFStreams {
			return nil, fmt.Errorf("pdf exceeds maximum stream count (%d)", maxPDFStreams)
		}
		streamCount++

		remaining := maxPDFTotalStreamBytes - totalBytes
		if remaining <= 0 {
			return nil, fmt.Errorf("%w: cumulative budget %d bytes exceeded", errPDFStreamLimitExceeded, maxPDFTotalStreamBytes)
		}
		streamLimit := min(int64(maxPDFStreamBytes), remaining)

		rawStream := data[after : after+eIdx]
		headerStart := max(0, absStart-512)
		header := data[headerStart:absStart]
		if bytes.Contains(header, []byte("/FlateDecode")) {
			decoded, err := inflateBounded(bytes.TrimSpace(rawStream), streamLimit)
			if err != nil {
				if errors.Is(err, errPDFStreamLimitExceeded) {
					return nil, err
				}
			} else {
				totalBytes += int64(len(decoded))
				streams = append(streams, decoded)
			}
		} else {
			if int64(len(rawStream)) > streamLimit {
				return nil, fmt.Errorf("%w: stream exceeds %d byte budget", errPDFStreamLimitExceeded, streamLimit)
			}
			totalBytes += int64(len(rawStream))
			streams = append(streams, rawStream)
		}
		pos = after + eIdx + len("endstream")
	}
	return streams, nil
}

func inflateBounded(raw []byte, limit int64) ([]byte, error) {
	if limit < 0 {
		return nil, errPDFStreamLimitExceeded
	}
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > limit {
		return nil, errPDFStreamLimitExceeded
	}
	return out, nil
}

func extractPDFTextOperators(stream []byte) string {
	var out strings.Builder
	n := len(stream)
	i := 0
	for i < n {
		switch stream[i] {
		case '(':
			lit, next := readPDFLiteralString(stream, i)
			i = next
			j := skipPDFWhitespace(stream, i)
			if j+1 < n && (stream[j] == 'T' && (stream[j+1] == 'j' || stream[j+1] == 'J')) {
				out.WriteString(lit)
				out.WriteByte('\n')
				i = j + 2
			}
		case '[':
			i++
			var parts strings.Builder
			for i < n && stream[i] != ']' {
				if stream[i] == '(' {
					lit, next := readPDFLiteralString(stream, i)
					parts.WriteString(lit)
					i = next
				} else {
					i++
				}
			}
			if i < n && stream[i] == ']' {
				i++
			}
			j := skipPDFWhitespace(stream, i)
			if j+1 < n && stream[j] == 'T' && stream[j+1] == 'J' {
				if parts.Len() > 0 {
					out.WriteString(parts.String())
					out.WriteByte('\n')
				}
				i = j + 2
			}
		default:
			i++
		}
	}
	return out.String()
}

func skipPDFWhitespace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n') {
		i++
	}
	return i
}

func readPDFLiteralString(b []byte, start int) (string, int) {
	var out strings.Builder
	depth := 0
	i := start
	for i < len(b) {
		c := b[i]
		if c == '(' {
			if depth > 0 {
				out.WriteByte('(')
			}
			depth++
			i++
			continue
		}
		if c == ')' {
			depth--
			i++
			if depth <= 0 {
				break
			}
			out.WriteByte(')')
			continue
		}
		if c == '\\' && i+1 < len(b) {
			i++
			esc := b[i]
			switch esc {
			case 'n':
				out.WriteByte('\n')
				i++
			case 'r':
				out.WriteByte('\r')
				i++
			case 't':
				out.WriteByte('\t')
				i++
			case 'b':
				out.WriteByte('\b')
				i++
			case 'f':
				out.WriteByte('\f')
				i++
			case '(', ')', '\\':
				out.WriteByte(esc)
				i++
			case '\r':
				i++
				if i < len(b) && b[i] == '\n' {
					i++
				}
			case '\n':
				i++
			default:
				if esc >= '0' && esc <= '7' {
					end := i + 1
					for end < len(b) && end < i+3 && b[end] >= '0' && b[end] <= '7' {
						end++
					}
					if v, err := strconv.ParseUint(string(b[i:end]), 8, 8); err == nil {
						out.WriteByte(byte(v))
					}
					i = end
				} else {
					out.WriteByte(esc)
					i++
				}
			}
			continue
		}
		out.WriteByte(c)
		i++
	}
	return out.String(), i
}

func pdfEscapeString(s string) string {
	var out strings.Builder
	out.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '(', ')':
			out.WriteByte('\\')
			out.WriteByte(s[i])
		default:
			out.WriteByte(s[i])
		}
	}
	return out.String()
}

func pdfSanitizeASCII(s string) string {
	s = sanitizeDocumentText(s)
	var out strings.Builder
	out.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 0x20 && r <= 0x7e:
			out.WriteRune(r)
		case r == '\t':
			out.WriteString("    ")
		case r == '—' || r == '–':
			out.WriteByte('-')
		case r == '“' || r == '”':
			out.WriteByte('"')
		case r == '‘' || r == '’':
			out.WriteByte('\'')
		case r == '•':
			out.WriteString("* ")
		case unicode.IsSpace(r):
			out.WriteByte(' ')
		default:
			out.WriteByte('?')
		}
	}
	return strings.TrimRight(out.String(), " ")
}

func wrapLine(s string, maxLen int) []string {
	if len(s) <= maxLen {
		return []string{s}
	}
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	var res []string
	var cur strings.Builder
	for _, w := range words {
		if len(w) > maxLen {
			if cur.Len() > 0 {
				res = append(res, cur.String())
				cur.Reset()
			}
			for len(w) > maxLen {
				res = append(res, w[:maxLen])
				w = w[maxLen:]
			}
			cur.WriteString(w)
			continue
		}
		if cur.Len() == 0 {
			cur.WriteString(w)
		} else if cur.Len()+1+len(w) <= maxLen {
			cur.WriteByte(' ')
			cur.WriteString(w)
		} else {
			res = append(res, cur.String())
			cur.Reset()
			cur.WriteString(w)
		}
	}
	if cur.Len() > 0 {
		res = append(res, cur.String())
	}
	return res
}

func excerptAround(text string, idx, window int) string {
	if len(text) <= window {
		return strings.Join(strings.Fields(text), " ")
	}
	start := max(0, idx-window/3)
	end := min(len(text), start+window)
	snippet := strings.Join(strings.Fields(text[start:end]), " ")
	if start > 0 {
		snippet = "..." + snippet
	}
	if end < len(text) {
		snippet += "..."
	}
	return snippet
}
