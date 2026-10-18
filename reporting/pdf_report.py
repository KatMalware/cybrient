import os
import datetime
from collections import Counter
try:
    from reportlab.lib.pagesizes import letter
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False
    try:
        from fpdf import FPDF
        FPDF_AVAILABLE = True
    except ImportError:
        FPDF_AVAILABLE = False


class PDFReportGenerator:
    def __init__(self, findings, target, scan_duration, scan_mode, config=None):
        self.findings = findings
        self.target = target
        self.scan_duration = scan_duration
        self.scan_mode = scan_mode
        self.config = config or {}

    def generate(self, output_path: str) -> str:
        """Generate a professional PDF security report."""
        if not REPORTLAB_AVAILABLE and not FPDF_AVAILABLE:
            raise ImportError("Neither reportlab nor fpdf2 is available for PDF generation. Please install one.")

        if REPORTLAB_AVAILABLE:
            return self._generate_reportlab(output_path)
        else:
            return self._generate_fpdf(output_path)

    def _generate_reportlab(self, output_path: str) -> str:
        doc = SimpleDocTemplate(output_path, pagesize=letter,
                                rightMargin=72, leftMargin=72,
                                topMargin=72, bottomMargin=18)
        Story = []
        styles = getSampleStyleSheet()
        
        # Custom Styles
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            alignment=1 # Center
        )
        heading_style = styles["Heading2"]
        normal_style = styles["Normal"]

        # Title Page
        Story.append(Spacer(1, 2 * inch))
        Story.append(Paragraph("Cybrient Security Report", title_style))
        Story.append(Spacer(1, 0.5 * inch))
        Story.append(Paragraph(f"<b>Target:</b> {self.target}", styles["Normal"]))
        Story.append(Paragraph(f"<b>Date:</b> {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles["Normal"]))
        Story.append(Paragraph(f"<b>Scan Mode:</b> {self.scan_mode}", styles["Normal"]))
        Story.append(Paragraph(f"<b>Scan Duration:</b> {self.scan_duration}", styles["Normal"]))
        Story.append(PageBreak())

        # Executive Summary
        Story.append(Paragraph("Executive Summary", styles["Heading1"]))
        Story.append(Spacer(1, 0.2 * inch))
        
        severities = [f.get('severity', 'Info').upper() for f in self.findings]
        counts = Counter(severities)
        
        data = [['Severity', 'Count']]
        for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
            if counts.get(sev, 0) > 0:
                data.append([sev, str(counts[sev])])
                
        if len(data) > 1:
            t = Table(data, colWidths=[2 * inch, 2 * inch])
            t.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            Story.append(t)
        else:
            Story.append(Paragraph("No vulnerabilities found.", normal_style))
        
        Story.append(PageBreak())

        # Detailed Findings
        Story.append(Paragraph("Detailed Findings", styles["Heading1"]))
        Story.append(Spacer(1, 0.2 * inch))

        for finding in self.findings:
            title = finding.get('title', 'Untitled Finding')
            severity = finding.get('severity', 'Info').upper()
            
            sev_color = colors.black
            if severity == 'CRITICAL': sev_color = colors.darkred
            elif severity == 'HIGH': sev_color = colors.red
            elif severity == 'MEDIUM': sev_color = colors.orange
            elif severity == 'LOW': sev_color = colors.blue
            
            title_p = Paragraph(f"<font color={sev_color.hexval()}><b>[{severity}]</b></font> {title}", heading_style)
            Story.append(title_p)
            
            details = [
                ['Attribute', 'Value'],
                ['URL', finding.get('url', 'N/A')],
                ['Parameter', finding.get('parameter', 'N/A')],
                ['CVSS', str(finding.get('cvss', 'N/A'))],
                ['CWE ID', str(finding.get('cwe', 'N/A'))],
                ['OWASP', str(finding.get('owasp', 'N/A'))],
            ]
            
            dt = Table(details, colWidths=[1.5 * inch, 4 * inch])
            dt.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.lightgrey),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                ('ALIGN', (0, 0), (0, -1), 'LEFT'),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ]))
            Story.append(dt)
            Story.append(Spacer(1, 0.1 * inch))
            
            Story.append(Paragraph("<b>Description:</b>", normal_style))
            Story.append(Paragraph(finding.get('description', 'N/A').replace('\n', '<br/>'), normal_style))
            Story.append(Spacer(1, 0.1 * inch))
            
            Story.append(Paragraph("<b>Remediation:</b>", normal_style))
            Story.append(Paragraph(finding.get('remediation', 'N/A').replace('\n', '<br/>'), normal_style))
            Story.append(Spacer(1, 0.2 * inch))
            Story.append(PageBreak())

        # Appendix
        Story.append(Paragraph("Appendix: Configuration", styles["Heading1"]))
        Story.append(Paragraph(f"Config: {str(self.config)}", normal_style))

        doc.build(Story)
        return output_path
        
    def _generate_fpdf(self, output_path: str) -> str:
        pdf = FPDF()
        pdf.add_page()
        pdf.set_font("Arial", 'B', 16)
        pdf.cell(200, 10, txt="Cybrient Security Report", ln=True, align='C')
        
        pdf.set_font("Arial", size=12)
        pdf.cell(200, 10, txt=f"Target: {self.target}", ln=True)
        pdf.cell(200, 10, txt=f"Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True)
        
        pdf.add_page()
        pdf.set_font("Arial", 'B', 14)
        pdf.cell(200, 10, txt="Detailed Findings", ln=True)
        pdf.set_font("Arial", size=11)
        for f in self.findings:
            pdf.multi_cell(0, 10, txt=f"[{f.get('severity', 'INFO').upper()}] {f.get('title', 'Untitled')}")
            pdf.multi_cell(0, 8, txt=f"URL: {f.get('url', 'N/A')}\nDescription: {f.get('description', 'N/A')}")
            pdf.ln(5)

        pdf.output(output_path)
        return output_path
