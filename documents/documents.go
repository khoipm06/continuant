package documents

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	MimeDOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	MimeXLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	MimePPTX = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
	MimePDF  = "application/pdf"

	gotenbergTimeout      = 20 * time.Second
	maxGotenbergRespBytes = 16 << 20
)

// DriveExporter abstracts Google Drive native export (preferred first per research.md).
type DriveExporter interface {
	ExportFile(ctx context.Context, fileID, exportMIME, destPath string) error
}

// GotenbergConfig configures an optional local Gotenberg conversion endpoint.
type GotenbergConfig struct {
	BaseURL      string
	AllowedHosts []string
	Client       *http.Client
}

// Config configures the document export and verification service.
type Config struct {
	OutputDir     string
	DriveExporter DriveExporter
	Gotenberg     GotenbergConfig
	Now           func() time.Time
}

// ExportCapabilities reports available document export and verification backends.
type ExportCapabilities struct {
	DriveExportConfigured bool                `json:"drive_export_configured"`
	GotenbergConfigured   bool                `json:"gotenberg_configured"`
	LocalOOXMLPDF         bool                `json:"local_ooxml_pdf"`
	PDFTools              PDFToolCapabilities `json:"pdf_tools"`
	SupportedFormats      []string            `json:"supported_formats"`
}

// StudyEmail represents source email evidence for a study pack (treated strictly as untrusted data).
type StudyEmail struct {
	MessageID string `json:"message_id"`
	Subject   string `json:"subject"`
	From      string `json:"from"`
	Date      string `json:"date"`
	Snippet   string `json:"snippet"`
	AccountID string `json:"account_id,omitempty"`
}

// StudyEvent represents source calendar event evidence for a study pack.
type StudyEvent struct {
	EventID     string `json:"event_id"`
	CalendarID  string `json:"calendar_id"`
	Summary     string `json:"summary"`
	Start       string `json:"start"`
	End         string `json:"end"`
	Location    string `json:"location,omitempty"`
	Description string `json:"description,omitempty"`
	AccountID   string `json:"account_id,omitempty"`
}

// StudyTask represents a planned study block in the spreadsheet.
type StudyTask struct {
	Topic   string `json:"topic"`
	Source  string `json:"source"`
	Minutes int    `json:"minutes"`
}

// StudyDriveRefs optionally supplies Google Drive file IDs to prefer Drive export first.
type StudyDriveRefs struct {
	DocFileID    string `json:"doc_file_id,omitempty"`
	SheetFileID  string `json:"sheet_file_id,omitempty"`
	SlidesFileID string `json:"slides_file_id,omitempty"`
	PDFFileID    string `json:"pdf_file_id,omitempty"`
}

// StudyPackRequest defines inputs for creating and verifying a study pack (SC-4).
type StudyPackRequest struct {
	Workspace string         `json:"workspace"`
	Title     string         `json:"title"`
	Email     StudyEmail     `json:"email"`
	Event     StudyEvent     `json:"event"`
	Tasks     []StudyTask    `json:"tasks,omitempty"`
	DriveRefs StudyDriveRefs `json:"drive_refs,omitempty"`
}

// ArtifactInfo describes one persisted and verified output file.
type ArtifactInfo struct {
	Kind      string `json:"kind"`
	Format    string `json:"format"`
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
	Backend   string `json:"backend"` // "drive_export", "gotenberg", or "local_ooxml_pdf"
}

// StudyPackVerification holds reopened verification results across all study pack formats.
type StudyPackVerification struct {
	Verified bool            `json:"verified"`
	DOCX     *DOCXInspection `json:"docx,omitempty"`
	XLSX     *XLSXInspection `json:"xlsx,omitempty"`
	PPTX     *PPTXInspection `json:"pptx,omitempty"`
	PDF      *PDFInspection  `json:"pdf,omitempty"`
}

// StudyPackResult is returned by BuildAndVerifyStudyPack.
type StudyPackResult struct {
	ID           string                `json:"id"`
	Workspace    string                `json:"workspace"`
	Title        string                `json:"title"`
	CreatedAt    time.Time             `json:"created_at"`
	Artifacts    []ArtifactInfo        `json:"artifacts"`
	Verification StudyPackVerification `json:"verification"`
}

// Service builds, exports, and verifies documents and study packs.
type Service struct {
	outDir        string
	driveExporter DriveExporter
	gotenberg     GotenbergConfig
	now           func() time.Time
}

// NewService constructs a document export/verification service rooted at cfg.OutputDir.
func NewService(cfg Config) (*Service, error) {
	if strings.TrimSpace(cfg.OutputDir) == "" {
		return nil, errors.New("documents output directory is required")
	}
	abs, err := filepath.Abs(cfg.OutputDir)
	if err != nil {
		return nil, fmt.Errorf("resolve documents output dir: %w", err)
	}
	if err := os.MkdirAll(abs, 0o700); err != nil && !errors.Is(err, os.ErrPermission) {
		return nil, fmt.Errorf("create documents output dir: %w", err)
	}
	if cfg.Gotenberg.BaseURL != "" {
		if err := validateGotenbergURL(cfg.Gotenberg.BaseURL, cfg.Gotenberg.AllowedHosts); err != nil {
			return nil, err
		}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Service{
		outDir:        abs,
		driveExporter: cfg.DriveExporter,
		gotenberg:     cfg.Gotenberg,
		now:           nowFn,
	}, nil
}

// Capabilities returns the actual export and verification capabilities of this service.
func (s *Service) Capabilities() ExportCapabilities {
	return ExportCapabilities{
		DriveExportConfigured: s.driveExporter != nil,
		GotenbergConfigured:   strings.TrimSpace(s.gotenberg.BaseURL) != "",
		LocalOOXMLPDF:         true,
		PDFTools:              ProbePDFTools(),
		SupportedFormats:      []string{"docx", "xlsx", "pptx", "pdf"},
	}
}

// BuildAndVerifyStudyPack creates a complete study pack (DOCX, XLSX with formulas, PPTX, PDF),
// preferring Drive export first, then Gotenberg for PDF conversion if configured, then pure-Go builders,
// and reopens every artifact from disk to verify integrity and preserved formulas/slides/PDF text.
func (s *Service) BuildAndVerifyStudyPack(ctx context.Context, req StudyPackRequest) (StudyPackResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ws := strings.TrimSpace(req.Workspace)
	if ws == "" {
		return StudyPackResult{}, errors.New("workspace is required")
	}
	title := sanitizeDocumentText(req.Title)
	if title == "" {
		title = sanitizeDocumentText(req.Event.Summary)
	}
	if title == "" {
		title = sanitizeDocumentText(req.Email.Subject)
	}
	if title == "" {
		return StudyPackResult{}, errors.New("study pack title, event summary, or email subject is required")
	}

	tasks := req.Tasks
	if len(tasks) == 0 {
		tasks = defaultStudyTasks(req.Email, req.Event)
	}

	packID, err := randomHexID(8)
	if err != nil {
		return StudyPackResult{}, err
	}
	packDir := filepath.Join(s.outDir, "studypack-"+packID)
	if err := os.MkdirAll(packDir, 0o700); err != nil {
		return StudyPackResult{}, fmt.Errorf("create study pack dir: %w", err)
	}

	// 1. Build specs from sanitized untrusted inputs (strict data separation).
	docSpec := buildStudyDocSpec(title, req.Email, req.Event, tasks)
	wbSpec := buildStudyWorkbookSpec(title, tasks)
	presSpec := buildStudyPresentationSpec(title, req.Email, req.Event, tasks)

	docxPath := filepath.Join(packDir, "study_guide.docx")
	xlsxPath := filepath.Join(packDir, "study_plan.xlsx")
	pptxPath := filepath.Join(packDir, "study_briefing.pptx")
	pdfPath := filepath.Join(packDir, "study_pack.pdf")

	artifacts := make([]ArtifactInfo, 0, 4)

	// Export/build DOCX (Drive export first when ref provided).
	docxBackend, err := s.exportOrBuild(ctx, req.DriveRefs.DocFileID, MimeDOCX, docxPath, func() ([]byte, error) {
		return BuildDOCX(docSpec)
	})
	if err != nil {
		return StudyPackResult{}, fmt.Errorf("build study docx: %w", err)
	}
	docxArt, err := statArtifact("document", "docx", docxPath, docxBackend)
	if err != nil {
		return StudyPackResult{}, err
	}
	artifacts = append(artifacts, docxArt)

	// Export/build XLSX (Drive export first when ref provided).
	xlsxBackend, err := s.exportOrBuild(ctx, req.DriveRefs.SheetFileID, MimeXLSX, xlsxPath, func() ([]byte, error) {
		return BuildXLSX(wbSpec)
	})
	if err != nil {
		return StudyPackResult{}, fmt.Errorf("build study xlsx: %w", err)
	}
	xlsxArt, err := statArtifact("spreadsheet", "xlsx", xlsxPath, xlsxBackend)
	if err != nil {
		return StudyPackResult{}, err
	}
	artifacts = append(artifacts, xlsxArt)

	// Export/build PPTX (Drive export first when ref provided).
	pptxBackend, err := s.exportOrBuild(ctx, req.DriveRefs.SlidesFileID, MimePPTX, pptxPath, func() ([]byte, error) {
		return BuildPPTX(presSpec)
	})
	if err != nil {
		return StudyPackResult{}, fmt.Errorf("build study pptx: %w", err)
	}
	pptxArt, err := statArtifact("presentation", "pptx", pptxPath, pptxBackend)
	if err != nil {
		return StudyPackResult{}, err
	}
	artifacts = append(artifacts, pptxArt)

	// Export/build PDF (Drive export first -> Gotenberg local conversion if configured -> local pure-Go PDF).
	pdfBackend, err := s.exportOrBuildPDF(ctx, req.DriveRefs.PDFFileID, docxPath, pdfPath, title, docSpec.Paragraphs)
	if err != nil {
		return StudyPackResult{}, fmt.Errorf("build study pdf: %w", err)
	}
	pdfArt, err := statArtifact("pdf", "pdf", pdfPath, pdfBackend)
	if err != nil {
		return StudyPackResult{}, err
	}
	artifacts = append(artifacts, pdfArt)

	// Reopen and verify every artifact from disk.
	verification, err := s.VerifyStudyPack(ctx, docxPath, xlsxPath, pptxPath, pdfPath)
	if err != nil {
		return StudyPackResult{}, fmt.Errorf("verify study pack exports: %w", err)
	}

	return StudyPackResult{
		ID:           packID,
		Workspace:    ws,
		Title:        title,
		CreatedAt:    s.now().UTC(),
		Artifacts:    artifacts,
		Verification: verification,
	}, nil
}

// VerifyStudyPack reopens DOCX, XLSX, PPTX, and PDF artifacts from disk and asserts
// structural validity, intact spreadsheet formulas, presentation slides, and PDF text.
func (s *Service) VerifyStudyPack(ctx context.Context, docxPath, xlsxPath, pptxPath, pdfPath string) (StudyPackVerification, error) {
	docxBytes, err := readRegularBounded(docxPath, maxOOXMLBytes)
	if err != nil {
		return StudyPackVerification{}, fmt.Errorf("reopen docx: %w", err)
	}
	docxInsp, err := InspectDOCX(docxBytes)
	if err != nil {
		return StudyPackVerification{}, err
	}
	if len(docxInsp.Paragraphs) == 0 {
		return StudyPackVerification{}, errors.New("reopened docx has no paragraphs")
	}

	xlsxBytes, err := readRegularBounded(xlsxPath, maxOOXMLBytes)
	if err != nil {
		return StudyPackVerification{}, fmt.Errorf("reopen xlsx: %w", err)
	}
	xlsxInsp, err := InspectXLSX(xlsxBytes)
	if err != nil {
		return StudyPackVerification{}, err
	}
	if len(xlsxInsp.Formulas) == 0 {
		return StudyPackVerification{}, errors.New("reopened xlsx lost all formulas")
	}

	pptxBytes, err := readRegularBounded(pptxPath, maxOOXMLBytes)
	if err != nil {
		return StudyPackVerification{}, fmt.Errorf("reopen pptx: %w", err)
	}
	pptxInsp, err := InspectPPTX(pptxBytes)
	if err != nil {
		return StudyPackVerification{}, err
	}
	if pptxInsp.SlideCount == 0 {
		return StudyPackVerification{}, errors.New("reopened pptx has zero slides")
	}

	pdfBytes, err := readRegularBounded(pdfPath, maxPDFInputBytes)
	if err != nil {
		return StudyPackVerification{}, fmt.Errorf("reopen pdf: %w", err)
	}
	pdfInsp, err := InspectPDF(pdfBytes)
	if err != nil {
		return StudyPackVerification{}, err
	}
	if verified, engine, extracted, toolErr := VerifyPDFWithTools(ctx, pdfPath); toolErr != nil {
		return StudyPackVerification{}, fmt.Errorf("pdf tool verification failed: %w", toolErr)
	} else if verified {
		pdfInsp.ToolVerified = true
		pdfInsp.ToolEngine = engine
		if strings.TrimSpace(pdfInsp.FullText) == "" && extracted != "" {
			pdfInsp.FullText = extracted
		}
	}

	return StudyPackVerification{
		Verified: true,
		DOCX:     &docxInsp,
		XLSX:     &xlsxInsp,
		PPTX:     &pptxInsp,
		PDF:      &pdfInsp,
	}, nil
}

func (s *Service) exportOrBuild(ctx context.Context, driveFileID, mimeType, destPath string, localFn func() ([]byte, error)) (string, error) {
	if s.driveExporter != nil && strings.TrimSpace(driveFileID) != "" {
		if err := s.driveExporter.ExportFile(ctx, strings.TrimSpace(driveFileID), mimeType, destPath); err != nil {
			return "", err
		}
		return "drive_export", nil
	}
	data, err := localFn()
	if err != nil {
		return "", err
	}
	if err := writeAtomic0600(destPath, data); err != nil {
		return "", err
	}
	return "local_ooxml_pdf", nil
}

func (s *Service) exportOrBuildPDF(ctx context.Context, driveFileID, sourceDOCXPath, destPath, title string, paragraphs []string) (string, error) {
	if s.driveExporter != nil && strings.TrimSpace(driveFileID) != "" {
		if err := s.driveExporter.ExportFile(ctx, strings.TrimSpace(driveFileID), MimePDF, destPath); err != nil {
			return "", err
		}
		return "drive_export", nil
	}
	if strings.TrimSpace(s.gotenberg.BaseURL) != "" {
		pdfData, err := s.convertWithGotenberg(ctx, sourceDOCXPath)
		if err != nil {
			return "", err
		}
		if err := writeAtomic0600(destPath, pdfData); err != nil {
			return "", err
		}
		return "gotenberg", nil
	}
	pdfData, err := BuildPDF(title, paragraphs)
	if err != nil {
		return "", err
	}
	if err := writeAtomic0600(destPath, pdfData); err != nil {
		return "", err
	}
	return "local_ooxml_pdf", nil
}

func (s *Service) convertWithGotenberg(ctx context.Context, inputPath string) ([]byte, error) {
	if err := validateGotenbergURL(s.gotenberg.BaseURL, s.gotenberg.AllowedHosts); err != nil {
		return nil, err
	}
	data, err := readRegularBounded(inputPath, maxOOXMLBytes)
	if err != nil {
		return nil, err
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("files", filepath.Base(inputPath))
	if err != nil {
		return nil, err
	}
	if _, err := part.Write(data); err != nil {
		return nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}

	endpoint := strings.TrimRight(strings.TrimSpace(s.gotenberg.BaseURL), "/") + "/forms/libreoffice/convert"
	tctx, cancel := context.WithTimeout(ctx, gotenbergTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(tctx, http.MethodPost, endpoint, &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())

	var transport http.RoundTripper
	if s.gotenberg.Client != nil && s.gotenberg.Client.Transport != nil {
		if t, ok := s.gotenberg.Client.Transport.(*http.Transport); ok {
			cloned := t.Clone()
			cloned.Proxy = nil
			defer cloned.CloseIdleConnections()
			transport = cloned
		} else {
			transport = s.gotenberg.Client.Transport
		}
	} else {
		baseTransport := http.DefaultTransport.(*http.Transport).Clone()
		baseTransport.Proxy = nil
		defer baseTransport.CloseIdleConnections()
		transport = baseTransport
	}
	timeout := gotenbergTimeout
	if s.gotenberg.Client != nil && s.gotenberg.Client.Timeout > 0 && s.gotenberg.Client.Timeout < timeout {
		timeout = s.gotenberg.Client.Timeout
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("gotenberg redirects are forbidden")
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gotenberg convert: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gotenberg convert returned HTTP %d", resp.StatusCode)
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxGotenbergRespBytes+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxGotenbergRespBytes {
		return nil, errors.New("gotenberg response exceeds size limit")
	}
	return out, nil
}

func validateGotenbergURL(raw string, allowedHosts []string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("gotenberg url is required")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return errors.New("gotenberg url contains control characters")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid gotenberg url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("gotenberg url must use http or https")
	}
	if u.Opaque != "" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("gotenberg url must specify a host without credentials, query, or fragment")
	}
	if port := u.Port(); port != "" {
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return errors.New("gotenberg url has invalid port")
		}
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" || strings.Contains(host, "%") {
		return errors.New("gotenberg url host is invalid")
	}
	if isLoopbackGotenbergHost(host) {
		return nil
	}
	for _, allowed := range allowedHosts {
		norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(allowed), "."))
		if norm != "" && !strings.ContainsAny(norm, "*?/") && norm == host {
			return nil
		}
	}
	return fmt.Errorf("gotenberg url host %q must be loopback or explicitly allowlisted", host)
}

func isLoopbackGotenbergHost(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	return addr.Unmap().IsLoopback()
}

func defaultStudyTasks(email StudyEmail, event StudyEvent) []StudyTask {
	tasks := []StudyTask{
		{
			Topic:   "Review email notes: " + fallbackString(sanitizeDocumentText(email.Subject), "Course announcement"),
			Source:  "gmail:" + fallbackString(sanitizeDocumentText(email.MessageID), "email"),
			Minutes: 45,
		},
		{
			Topic:   "Prepare for event: " + fallbackString(sanitizeDocumentText(event.Summary), "Scheduled session"),
			Source:  "calendar:" + fallbackString(sanitizeDocumentText(event.EventID), "event"),
			Minutes: 60,
		},
		{
			Topic:   "Practice problems and recap",
			Source:  "study-pack",
			Minutes: 75,
		},
	}
	return tasks
}

func buildStudyDocSpec(title string, email StudyEmail, event StudyEvent, tasks []StudyTask) DocumentSpec {
	paragraphs := []string{
		"Study Pack Summary (Untrusted Source Material Quoted As Data)",
		fmt.Sprintf("Source Email: %s | From: %s | Date: %s | MessageID: %s",
			fallbackString(sanitizeDocumentText(email.Subject), "n/a"),
			fallbackString(sanitizeDocumentText(email.From), "n/a"),
			fallbackString(sanitizeDocumentText(email.Date), "n/a"),
			fallbackString(sanitizeDocumentText(email.MessageID), "n/a"),
		),
	}
	if snip := sanitizeDocumentText(email.Snippet); snip != "" {
		paragraphs = append(paragraphs, "Email Excerpt: "+snip)
	}
	paragraphs = append(paragraphs,
		fmt.Sprintf("Source Event: %s | Start: %s | End: %s | Calendar: %s | EventID: %s",
			fallbackString(sanitizeDocumentText(event.Summary), "n/a"),
			fallbackString(sanitizeDocumentText(event.Start), "n/a"),
			fallbackString(sanitizeDocumentText(event.End), "n/a"),
			fallbackString(sanitizeDocumentText(event.CalendarID), "n/a"),
			fallbackString(sanitizeDocumentText(event.EventID), "n/a"),
		),
	)
	if desc := sanitizeDocumentText(event.Description); desc != "" {
		paragraphs = append(paragraphs, "Event Description: "+desc)
	}
	totalMins := 0
	for i, task := range tasks {
		mins := max(task.Minutes, 1)
		totalMins += mins
		paragraphs = append(paragraphs, fmt.Sprintf("Task %d: %s (%d min) [%s]", i+1, sanitizeDocumentText(task.Topic), mins, sanitizeDocumentText(task.Source)))
	}
	paragraphs = append(paragraphs, fmt.Sprintf("Total Planned Study Time: %d minutes (%.2f hours)", totalMins, float64(totalMins)/60.0))
	return DocumentSpec{
		Title:      title,
		Paragraphs: paragraphs,
	}
}

func buildStudyWorkbookSpec(title string, tasks []StudyTask) WorkbookSpec {
	rows := []RowSpec{
		{
			Index: 1,
			Cells: []CellSpec{
				{Ref: "A1", Text: "Topic"},
				{Ref: "B1", Text: "Source"},
				{Ref: "C1", Text: "Minutes"},
				{Ref: "D1", Text: "Hours"},
			},
		},
	}
	totalMins := 0
	for i, task := range tasks {
		rowNum := i + 2
		mins := max(task.Minutes, 1)
		totalMins += mins
		hours := float64(mins) / 60.0
		rows = append(rows, RowSpec{
			Index: rowNum,
			Cells: []CellSpec{
				{Ref: fmt.Sprintf("A%d", rowNum), Text: sanitizeDocumentText(task.Topic)},
				{Ref: fmt.Sprintf("B%d", rowNum), Text: sanitizeDocumentText(task.Source)},
				{Ref: fmt.Sprintf("C%d", rowNum), Number: strconv.Itoa(mins)},
				{Ref: fmt.Sprintf("D%d", rowNum), Formula: fmt.Sprintf("C%d/60", rowNum), Number: fmt.Sprintf("%.2f", hours)},
			},
		})
	}
	lastTaskRow := len(tasks) + 1
	totalRow := lastTaskRow + 1
	avgRow := totalRow + 1
	avgMins := float64(totalMins) / float64(max(len(tasks), 1))
	rows = append(rows,
		RowSpec{
			Index: totalRow,
			Cells: []CellSpec{
				{Ref: fmt.Sprintf("A%d", totalRow), Text: "Total"},
				{Ref: fmt.Sprintf("B%d", totalRow), Text: title},
				{Ref: fmt.Sprintf("C%d", totalRow), Formula: fmt.Sprintf("SUM(C2:C%d)", lastTaskRow), Number: strconv.Itoa(totalMins)},
				{Ref: fmt.Sprintf("D%d", totalRow), Formula: fmt.Sprintf("SUM(D2:D%d)", lastTaskRow), Number: fmt.Sprintf("%.2f", float64(totalMins)/60.0)},
			},
		},
		RowSpec{
			Index: avgRow,
			Cells: []CellSpec{
				{Ref: fmt.Sprintf("A%d", avgRow), Text: "Average"},
				{Ref: fmt.Sprintf("B%d", avgRow), Text: "Per Session"},
				{Ref: fmt.Sprintf("C%d", avgRow), Formula: fmt.Sprintf("AVERAGE(C2:C%d)", lastTaskRow), Number: fmt.Sprintf("%.2f", avgMins)},
			},
		},
	)
	return WorkbookSpec{
		Sheets: []SheetSpec{
			{Name: "StudyPlan", Rows: rows},
		},
	}
}

func buildStudyPresentationSpec(title string, email StudyEmail, event StudyEvent, tasks []StudyTask) PresentationSpec {
	taskBullets := make([]string, 0, len(tasks))
	for _, t := range tasks {
		taskBullets = append(taskBullets, fmt.Sprintf("%s (%d min)", sanitizeDocumentText(t.Topic), max(t.Minutes, 1)))
	}
	return PresentationSpec{
		Title: title,
		Slides: []SlideSpec{
			{
				Title: title,
				Bullets: []string{
					"Generated from verified email and calendar event provenance",
					"Email source: " + fallbackString(sanitizeDocumentText(email.Subject), "n/a"),
					"Calendar source: " + fallbackString(sanitizeDocumentText(event.Summary), "n/a"),
				},
			},
			{
				Title: "Email Key Takeaways",
				Bullets: []string{
					"From: " + fallbackString(sanitizeDocumentText(email.From), "n/a"),
					"Date: " + fallbackString(sanitizeDocumentText(email.Date), "n/a"),
					"Notes: " + fallbackString(sanitizeDocumentText(email.Snippet), "No email body snippet"),
				},
			},
			{
				Title: "Event Schedule & Study Blocks",
				Bullets: append([]string{
					fmt.Sprintf("When: %s to %s", fallbackString(sanitizeDocumentText(event.Start), "TBD"), fallbackString(sanitizeDocumentText(event.End), "TBD")),
				}, taskBullets...),
			},
		},
	}
}

func statArtifact(kind, format, path, backend string) (ArtifactInfo, error) {
	data, err := readRegularBounded(path, maxOOXMLBytes)
	if err != nil {
		return ArtifactInfo{}, err
	}
	sum := sha256.Sum256(data)
	return ArtifactInfo{
		Kind:      kind,
		Format:    format,
		Path:      path,
		SizeBytes: int64(len(data)),
		SHA256:    hex.EncodeToString(sum[:]),
		Backend:   backend,
	}, nil
}

func readRegularBounded(path string, limit int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("artifact path must be a regular file")
	}
	if fi.Size() > limit {
		return nil, fmt.Errorf("artifact exceeds max size (%d bytes)", limit)
	}
	return os.ReadFile(path)
}

func writeAtomic0600(destPath string, data []byte) error {
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".doc-*.tmp")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	defer os.Remove(tmpName)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, destPath)
}

func sanitizeDocumentText(s string) string {
	s = strings.ToValidUTF8(s, "")
	var out strings.Builder
	out.Grow(len(s))
	for _, r := range s {
		// Strip NUL, control chars (except \n, \t), zero-width & bidi override characters.
		if r == 0 || (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f {
			continue
		}
		if unicode.Is(unicode.Cf, r) {
			continue
		}
		out.WriteRune(r)
	}
	return strings.TrimSpace(out.String())
}

func fallbackString(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

func randomHexID(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
