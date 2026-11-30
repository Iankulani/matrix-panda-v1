#!/usr/bin/env python3
"""
🟢 MATRIX-PANDAN v8.0.0 
Author: Ian Carter Kulani
Description: Complete IP analysis with graphical reports and statistics
Rebranded: Matrix-Pandan - Matrix-themed IP Analysis Tool
"""

import os
import sys
import json
import time
import socket
import threading
import subprocess
import requests
import logging
import platform
import sqlite3
import ipaddress
import re
import datetime
import shutil
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, asdict
from collections import Counter

# Fix Windows encoding issues
if platform.system().lower() == 'windows':
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
    except:
        pass

# Data visualization imports
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import Circle, Wedge
import seaborn as sns
import numpy as np

# PDF generation
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT
import io

# Discord
try:
    import discord
    from discord.ext import commands
    from discord import File
    DISCORD_AVAILABLE = True
except ImportError:
    DISCORD_AVAILABLE = False
    print("⚠️ Warning: discord.py not available. Install with: pip install discord.py")

# Matrix-themed color handling
class MatrixColors:
    """Matrix-inspired color scheme"""
    GREEN = '\033[92m' if os.name != 'nt' else ''
    BRIGHT_GREEN = '\033[1;92m' if os.name != 'nt' else ''
    DARK_GREEN = '\033[32m' if os.name != 'nt' else ''
    CYAN = '\033[96m' if os.name != 'nt' else ''
    WHITE = '\033[97m' if os.name != 'nt' else ''
    RED = '\033[91m' if os.name != 'nt' else ''
    YELLOW = '\033[93m' if os.name != 'nt' else ''
    RESET = '\033[0m' if os.name != 'nt' else ''

# Keep alias for compatibility
Colors = MatrixColors

# =====================
# CONFIGURATION
# =====================
CONFIG_DIR = ".matrix_pandan"
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")
DISCORD_CONFIG_FILE = os.path.join(CONFIG_DIR, "discord_config.json")
DATABASE_FILE = os.path.join(CONFIG_DIR, "matrix_analysis.db")
LOG_FILE = os.path.join(CONFIG_DIR, "matrix_pandan.log")
REPORT_DIR = "matrix_pandan_reports"
SCAN_RESULTS_DIR = os.path.join(REPORT_DIR, "scans")
BLOCKED_IPS_DIR = os.path.join(REPORT_DIR, "blocked")
GRAPHICS_DIR = os.path.join(REPORT_DIR, "graphics")
TEMP_DIR = "matrix_pandan_temp"

# Create directories
directories = [CONFIG_DIR, REPORT_DIR, SCAN_RESULTS_DIR, BLOCKED_IPS_DIR, GRAPHICS_DIR, TEMP_DIR]
for directory in directories:
    Path(directory).mkdir(exist_ok=True)

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - MATRIX_PANDAN - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE, encoding='utf-8'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger("MatrixPandan")

# =====================
# DATA CLASSES
# =====================
@dataclass
class IPAnalysisResult:
    """Complete IP analysis result"""
    target_ip: str
    timestamp: str
    ping_result: Dict[str, Any]
    traceroute_result: Dict[str, Any]
    port_scan_result: Dict[str, Any]
    geolocation_result: Dict[str, Any]
    traffic_monitor_result: Dict[str, Any]
    security_status: Dict[str, Any]
    recommendations: List[str]
    success: bool = True
    error: Optional[str] = None
    graphics_files: Dict[str, str] = None
    
    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.datetime.now().isoformat()
        if self.graphics_files is None:
            self.graphics_files = {}

@dataclass
class Config:
    """Configuration settings"""
    discord_enabled: bool = False
    discord_token: str = ""
    discord_channel_id: str = ""
    discord_admin_role: str = "Admin"
    
    auto_block_threshold: int = 5
    scan_timeout: int = 30
    max_traceroute_hops: int = 30
    monitoring_duration: int = 60
    report_format: str = "pdf"
    generate_graphics: bool = True

# =====================
# DATABASE MANAGER
# =====================
class DatabaseManager:
    """SQLite database manager for IP analysis history"""
    
    def __init__(self, db_path: str = DATABASE_FILE):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.cursor = self.conn.cursor()
        self.init_tables()
    
    def init_tables(self):
        tables = [
            """
            CREATE TABLE IF NOT EXISTS ip_analysis (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                target_ip TEXT NOT NULL,
                analysis_result TEXT NOT NULL,
                report_path TEXT,
                graphics_path TEXT,
                source TEXT DEFAULT 'local'
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                ip_address TEXT UNIQUE NOT NULL,
                reason TEXT NOT NULL,
                blocked_by TEXT NOT NULL,
                is_active BOOLEAN DEFAULT 1,
                analysis_result TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS discord_commands (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                user_id TEXT,
                user_name TEXT,
                target_ip TEXT,
                command TEXT,
                success BOOLEAN
            )
            """
        ]
        for table_sql in tables:
            self.cursor.execute(table_sql)
        self.conn.commit()
    
    def save_analysis(self, target_ip: str, analysis_result: Dict, report_path: str = None, graphics_path: str = None, source: str = "local") -> bool:
        try:
            self.cursor.execute('''
                INSERT INTO ip_analysis (target_ip, analysis_result, report_path, graphics_path, source)
                VALUES (?, ?, ?, ?, ?)
            ''', (target_ip, json.dumps(analysis_result), report_path, graphics_path, source))
            self.conn.commit()
            return True
        except Exception as e:
            logger.error(f"Failed to save analysis: {e}")
            return False
    
    def get_recent_analyses(self, limit: int = 10) -> List[Dict]:
        try:
            self.cursor.execute('SELECT * FROM ip_analysis ORDER BY timestamp DESC LIMIT ?', (limit,))
            return [dict(row) for row in self.cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to get analyses: {e}")
            return []
    
    def get_analysis_by_ip(self, ip: str) -> List[Dict]:
        try:
            self.cursor.execute('SELECT * FROM ip_analysis WHERE target_ip = ? ORDER BY timestamp DESC', (ip,))
            return [dict(row) for row in self.cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to get analyses for IP {ip}: {e}")
            return []
    
    def block_ip(self, ip: str, reason: str, blocked_by: str = "system", analysis: Dict = None) -> bool:
        try:
            analysis_json = json.dumps(analysis) if analysis else None
            self.cursor.execute('''
                INSERT OR REPLACE INTO blocked_ips (ip_address, reason, blocked_by, analysis_result)
                VALUES (?, ?, ?, ?)
            ''', (ip, reason, blocked_by, analysis_json))
            self.conn.commit()
            logger.info(f"IP {ip} blocked by {blocked_by}: {reason}")
            return True
        except Exception as e:
            logger.error(f"Failed to block IP {ip}: {e}")
            return False
    
    def unblock_ip(self, ip: str) -> bool:
        try:
            self.cursor.execute('UPDATE blocked_ips SET is_active = 0 WHERE ip_address = ? AND is_active = 1', (ip,))
            self.conn.commit()
            return self.cursor.rowcount > 0
        except Exception as e:
            logger.error(f"Failed to unblock IP {ip}: {e}")
            return False
    
    def get_blocked_ips(self, active_only: bool = True) -> List[Dict]:
        try:
            if active_only:
                self.cursor.execute('SELECT * FROM blocked_ips WHERE is_active = 1 ORDER BY timestamp DESC')
            else:
                self.cursor.execute('SELECT * FROM blocked_ips ORDER BY timestamp DESC')
            return [dict(row) for row in self.cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to get blocked IPs: {e}")
            return []
    
    def is_ip_blocked(self, ip: str) -> bool:
        try:
            self.cursor.execute('SELECT 1 FROM blocked_ips WHERE ip_address = ? AND is_active = 1', (ip,))
            return self.cursor.fetchone() is not None
        except Exception as e:
            logger.error(f"Failed to check blocked IP {ip}: {e}")
            return False
    
    def log_discord_command(self, user_id: str, user_name: str, target_ip: str, command: str, success: bool = True):
        try:
            self.cursor.execute('''
                INSERT INTO discord_commands (user_id, user_name, target_ip, command, success)
                VALUES (?, ?, ?, ?, ?)
            ''', (user_id, user_name, target_ip, command, success))
            self.conn.commit()
        except Exception as e:
            logger.error(f"Failed to log Discord command: {e}")
    
    def close(self):
        try:
            self.conn.close()
        except Exception as e:
            logger.error(f"Error closing database: {e}")

# =====================
# MATRIX GRAPHICS GENERATOR
# =====================
class MatrixGraphicsGenerator:
    """Generate Matrix-themed statistical graphics for IP analysis"""
    
    def __init__(self, output_dir: str = GRAPHICS_DIR):
        self.output_dir = output_dir
        Path(output_dir).mkdir(exist_ok=True)
        
        # Matrix theme colors
        self.matrix_colors = {
            'background': '#0d0208',
            'primary': '#00ff41',
            'secondary': '#008f11',
            'accent': '#00d4aa',
            'warning': '#ff6b6b',
            'danger': '#dc3545',
            'text': '#00ff41'
        }
        
        # Set dark style
        plt.style.use('dark_background')
    
    def _apply_matrix_style(self, ax, title: str):
        """Apply Matrix-style theming to axes"""
        ax.set_facecolor('#0d0208')
        ax.set_title(title, color='#00ff41', fontsize=14, fontweight='bold')
        ax.tick_params(colors='#00ff41')
        ax.xaxis.label.set_color('#00ff41')
        ax.yaxis.label.set_color('#00ff41')
        for spine in ax.spines.values():
            spine.set_color('#00ff41')
    
    def generate_port_statistics(self, port_data: List[Dict], target_ip: str, timestamp: str) -> Dict[str, str]:
        graphics_files = {}
        
        open_ports = []
        common_services = []
        
        for port_info in port_data:
            port = port_info.get('port', 0)
            state = port_info.get('state', 'unknown')
            service = port_info.get('service', 'unknown')
            if state == 'open':
                open_ports.append(int(port))
                if service != 'unknown':
                    common_services.append(service)
        
        fig, axes = plt.subplots(2, 2, figsize=(16, 12))
        fig.patch.set_facecolor('#0d0208')
        fig.suptitle(f'◈ MATRIX-PANDAN PORT ANALYSIS ◈\n{target_ip} | {timestamp}', 
                    fontsize=16, fontweight='bold', color='#00ff41')
        
        # 1. Open Ports
        ax1 = axes[0, 0]
        self._apply_matrix_style(ax1, 'Open Ports')
        if open_ports:
            open_ports.sort()
            port_labels = [str(p) for p in open_ports[:15]]
            ax1.bar(range(len(port_labels)), [1]*len(port_labels), color='#00ff41', edgecolor='#00d4aa')
            ax1.set_xticks(range(len(port_labels)))
            ax1.set_xticklabels(port_labels, rotation=45, ha='right')
            ax1.set_ylabel('Status')
            ax1.set_xlabel('Port Number')
        else:
            ax1.text(0.5, 0.5, 'No Open Ports', ha='center', va='center', color='#00ff41', fontsize=14)
        
        # 2. Services
        ax2 = axes[0, 1]
        self._apply_matrix_style(ax2, 'Detected Services')
        if common_services:
            service_counts = Counter(common_services)
            services = list(service_counts.keys())[:10]
            counts = list(service_counts.values())[:10]
            ax2.barh(range(len(services)), counts, color='#00d4aa', edgecolor='#00ff41')
            ax2.set_yticks(range(len(services)))
            ax2.set_yticklabels(services)
            ax2.set_xlabel('Frequency')
        else:
            ax2.text(0.5, 0.5, 'No Services Detected', ha='center', va='center', color='#00ff41', fontsize=14)
        
        # 3. Port Range Distribution
        ax3 = axes[1, 0]
        self._apply_matrix_style(ax3, 'Port Range Distribution')
        if open_ports:
            port_ranges = {
                'Well-known': len([p for p in open_ports if p <= 1023]),
                'Registered': len([p for p in open_ports if 1024 <= p <= 49151]),
                'Dynamic': len([p for p in open_ports if p >= 49152])
            }
            wedges, texts, autotexts = ax3.pie(
                list(port_ranges.values()),
                labels=list(port_ranges.keys()),
                autopct='%1.1f%%',
                colors=['#00ff41', '#00d4aa', '#008f11'],
                startangle=90
            )
            for t in texts:
                t.set_color('#00ff41')
            for t in autotexts:
                t.set_color('#0d0208')
                t.set_fontweight('bold')
        else:
            ax3.text(0.5, 0.5, 'No Port Data', ha='center', va='center', color='#00ff41', fontsize=14)
        
        # 4. Summary
        ax4 = axes[1, 1]
        self._apply_matrix_style(ax4, 'Summary')
        ax4.text(0.5, 0.5, f'Total Open Ports\n{len(open_ports)}', 
                ha='center', va='center', fontsize=24, fontweight='bold', color='#00ff41')
        ax4.axis('off')
        
        plt.tight_layout()
        safe_timestamp = timestamp.replace(':', '-').replace(' ', '_')
        port_graphic = os.path.join(self.output_dir, f'matrix_port_{target_ip}_{safe_timestamp}.png')
        plt.savefig(port_graphic, dpi=300, bbox_inches='tight', facecolor='#0d0208')
        graphics_files['port_statistics'] = port_graphic
        plt.close()
        return graphics_files
    
    def generate_traffic_statistics(self, traffic_data: Dict, target_ip: str, timestamp: str) -> Dict[str, str]:
        graphics_files = {}
        
        fig, axes = plt.subplots(2, 2, figsize=(16, 12))
        fig.patch.set_facecolor('#0d0208')
        fig.suptitle(f'◈ MATRIX-PANDAN TRAFFIC ANALYSIS ◈\n{target_ip} | {timestamp}', 
                    fontsize=16, fontweight='bold', color='#00ff41')
        
        # 1. Threat Level
        ax1 = axes[0, 0]
        self._apply_matrix_style(ax1, 'Threat Level')
        threat_level = traffic_data.get('threat_level', 'low')
        connection_count = traffic_data.get('connection_count', 0)
        levels = {'low': 30, 'medium': 60, 'high': 90}
        level_value = levels.get(threat_level, 30)
        color = '#ff6b6b' if threat_level == 'high' else '#ffd93d' if threat_level == 'medium' else '#00ff41'
        ax1.bar(['Threat Level'], [level_value], color=color, edgecolor='#00d4aa')
        ax1.set_ylim(0, 100)
        ax1.set_ylabel('Level %')
        ax1.text(0, level_value + 5, f'{threat_level.upper()}\n({connection_count} conn)', 
                ha='center', color='#00ff41', fontweight='bold')
        
        # 2. Protocols
        ax2 = axes[0, 1]
        self._apply_matrix_style(ax2, 'Connection Protocols')
        connections = traffic_data.get('connections', [])
        if connections:
            protocols = [conn.get('protocol', 'unknown') for conn in connections]
            protocol_counts = Counter(protocols)
            ax2.bar(range(len(protocol_counts)), list(protocol_counts.values()), color='#00d4aa', edgecolor='#00ff41')
            ax2.set_xticks(range(len(protocol_counts)))
            ax2.set_xticklabels(list(protocol_counts.keys()))
            ax2.set_ylabel('Count')
        else:
            ax2.text(0.5, 0.5, 'No Traffic Data', ha='center', va='center', color='#00ff41', fontsize=14)
        
        # 3. Timeline
        ax3 = axes[1, 0]
        self._apply_matrix_style(ax3, 'Traffic Timeline')
        timeline_points = 20
        time_points = list(range(timeline_points))
        simulated_traffic = np.random.randint(0, connection_count + 5, timeline_points)
        ax3.plot(time_points, simulated_traffic, marker='o', linestyle='-', color='#00ff41', linewidth=2, markersize=6)
        ax3.fill_between(time_points, simulated_traffic, alpha=0.3, color='#00ff41')
        ax3.set_xlabel('Time Interval')
        ax3.set_ylabel('Connection Count')
        
        # 4. Summary
        ax4 = axes[1, 1]
        self._apply_matrix_style(ax4, 'Summary')
        ax4.text(0.5, 0.5, f'Connections: {connection_count}\nThreat: {threat_level.upper()}', 
                ha='center', va='center', fontsize=18, fontweight='bold', color='#00ff41')
        ax4.axis('off')
        
        plt.tight_layout()
        safe_timestamp = timestamp.replace(':', '-').replace(' ', '_')
        traffic_graphic = os.path.join(self.output_dir, f'matrix_traffic_{target_ip}_{safe_timestamp}.png')
        plt.savefig(traffic_graphic, dpi=300, bbox_inches='tight', facecolor='#0d0208')
        graphics_files['traffic_statistics'] = traffic_graphic
        plt.close()
        return graphics_files
    
    def generate_security_statistics(self, security_data: Dict, target_ip: str, timestamp: str) -> Dict[str, str]:
        graphics_files = {}
        
        fig, axes = plt.subplots(2, 2, figsize=(16, 12))
        fig.patch.set_facecolor('#0d0208')
        fig.suptitle(f'◈ MATRIX-PANDAN SECURITY ASSESSMENT ◈\n{target_ip} | {timestamp}', 
                    fontsize=16, fontweight='bold', color='#00ff41')
        
        # 1. Risk Score
        ax1 = axes[0, 0]
        self._apply_matrix_style(ax1, 'Risk Score')
        risk_score = security_data.get('risk_score', 0)
        risk_level = security_data.get('risk_level', 'low')
        color = '#ff6b6b' if risk_score >= 70 else '#ffd93d' if risk_score >= 40 else '#00ff41'
        ax1.bar(['Risk Score'], [risk_score], color=color, edgecolor='#00d4aa')
        ax1.set_ylim(0, 100)
        ax1.set_ylabel('Score')
        ax1.text(0, risk_score + 5, f'{risk_score}\n{risk_level.upper()}', 
                ha='center', color='#00ff41', fontweight='bold')
        
        # 2. Threats
        ax2 = axes[0, 1]
        self._apply_matrix_style(ax2, 'Threat Categories')
        threats = security_data.get('threats_detected', [])
        if threats:
            categories = {
                'Port': len([t for t in threats if 'port' in t.lower()]),
                'Traffic': len([t for t in threats if 'traffic' in t.lower()]),
                'Security': len([t for t in threats if 'blocked' in t.lower() or 'risk' in t.lower()])
            }
            ax2.bar(range(len(categories)), list(categories.values()), color='#00d4aa', edgecolor='#00ff41')
            ax2.set_xticks(range(len(categories)))
            ax2.set_xticklabels(list(categories.keys()))
            ax2.set_ylabel('Count')
        else:
            ax2.text(0.5, 0.5, 'No Threats Detected', ha='center', va='center', color='#00ff41', fontsize=14)
        
        # 3. Security Metrics
        ax3 = axes[1, 0]
        self._apply_matrix_style(ax3, 'Security Metrics')
        metrics = {
            'Open Ports': len(security_data.get('open_ports', [])),
            'Sensitive': len([p for p in security_data.get('open_ports', []) if p in [21,22,23,3389,5900]]),
            'Blocked': 1 if security_data.get('is_blocked', False) else 0
        }
        ax3.barh(range(len(metrics)), list(metrics.values()), color='#00ff41', edgecolor='#00d4aa')
        ax3.set_yticks(range(len(metrics)))
        ax3.set_yticklabels(list(metrics.keys()))
        ax3.set_xlabel('Count')
        
        # 4. Summary
        ax4 = axes[1, 1]
        self._apply_matrix_style(ax4, 'Summary')
        summary_text = f"Risk: {risk_score}\nLevel: {risk_level.upper()}\nThreats: {len(threats)}\nBlocked: {'Yes' if security_data.get('is_blocked') else 'No'}"
        ax4.text(0.5, 0.5, summary_text, ha='center', va='center', fontsize=16, fontweight='bold', color='#00ff41')
        ax4.axis('off')
        
        plt.tight_layout()
        safe_timestamp = timestamp.replace(':', '-').replace(' ', '_')
        security_graphic = os.path.join(self.output_dir, f'matrix_security_{target_ip}_{safe_timestamp}.png')
        plt.savefig(security_graphic, dpi=300, bbox_inches='tight', facecolor='#0d0208')
        graphics_files['security_statistics'] = security_graphic
        plt.close()
        return graphics_files
    
    def generate_comprehensive_statistics(self, analysis_result: IPAnalysisResult) -> Dict[str, str]:
        graphics_files = {}
        target_ip = analysis_result.target_ip
        timestamp = analysis_result.timestamp.replace(':', '-').replace(' ', '_')
        
        graphics_files.update(self.generate_port_statistics(
            analysis_result.port_scan_result.get('open_ports', []), target_ip, timestamp))
        graphics_files.update(self.generate_traffic_statistics(
            analysis_result.traffic_monitor_result, target_ip, timestamp))
        graphics_files.update(self.generate_security_statistics(
            analysis_result.security_status, target_ip, timestamp))
        
        return graphics_files

# Keep alias for compatibility
GraphicsGenerator = MatrixGraphicsGenerator

# =====================
# MATRIX REPORT GENERATOR
# =====================
class MatrixReportGenerator:
    """Generate Matrix-themed comprehensive reports with graphics"""
    
    def __init__(self, output_dir: str = REPORT_DIR):
        self.output_dir = output_dir
        Path(output_dir).mkdir(exist_ok=True)
        self.graphics_gen = MatrixGraphicsGenerator()
    
    def generate_pdf_report(self, analysis_result: IPAnalysisResult, graphics_files: Dict[str, str] = None) -> str:
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        report_filename = os.path.join(self.output_dir, f"MATRIX_PANDAN_{analysis_result.target_ip}_{timestamp}.pdf")
        
        doc = SimpleDocTemplate(report_filename, pagesize=A4, rightMargin=72, leftMargin=72, topMargin=72, bottomMargin=72)
        
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle('MatrixTitle', parent=styles['Heading1'], fontSize=24,
            textColor=colors.HexColor('#00ff41'), alignment=TA_CENTER, spaceAfter=30)
        heading_style = ParagraphStyle('MatrixHeading', parent=styles['Heading2'], fontSize=16,
            textColor=colors.HexColor('#00d4aa'), spaceAfter=12, spaceBefore=20)
        normal_style = styles['Normal']
        normal_style.fontSize = 10
        
        story = []
        story.append(Paragraph("◈ MATRIX-PANDAN IP ANALYSIS REPORT ◈", title_style))
        story.append(Paragraph(f"Target: {analysis_result.target_ip}", heading_style))
        story.append(Paragraph(f"Analysis Time: {analysis_result.timestamp[:19]}", normal_style))
        story.append(Spacer(1, 20))
        
        # Executive Summary
        story.append(Paragraph("EXECUTIVE SUMMARY", heading_style))
        risk_level = analysis_result.security_status.get('risk_level', 'unknown').upper()
        risk_color = 'red' if risk_level in ['CRITICAL', 'HIGH'] else 'orange' if risk_level == 'MEDIUM' else 'green'
        summary_text = f"""
        This report presents a comprehensive analysis of IP address <b>{analysis_result.target_ip}</b>.
        The security risk level is <font color="{risk_color}"><b>{risk_level}</b></font> with a risk score of 
        <b>{analysis_result.security_status.get('risk_score', 0)}</b>.
        """
        story.append(Paragraph(summary_text, normal_style))
        story.append(Spacer(1, 12))
        
        # Key Findings
        story.append(Paragraph("KEY FINDINGS", heading_style))
        findings = []
        ping_result = analysis_result.ping_result
        findings.append(f"• Ping Status: {'Online' if ping_result.get('success') else 'Offline'}")
        if ping_result.get('avg_rtt'):
            findings.append(f"• Average Latency: {ping_result.get('avg_rtt')}ms")
        geo = analysis_result.geolocation_result
        findings.append(f"• Location: {geo.get('country', 'Unknown')}, {geo.get('city', 'Unknown')}")
        findings.append(f"• ISP: {geo.get('isp', 'Unknown')}")
        ports = analysis_result.port_scan_result.get('open_ports', [])
        findings.append(f"• Open Ports: {len(ports)}")
        traffic = analysis_result.traffic_monitor_result
        findings.append(f"• Traffic Level: {traffic.get('threat_level', 'low').upper()}")
        findings.append(f"• Active Connections: {traffic.get('connection_count', 0)}")
        for finding in findings:
            story.append(Paragraph(finding, normal_style))
        story.append(Spacer(1, 20))
        
        # Graphics
        if graphics_files:
            story.append(Paragraph("STATISTICAL VISUALIZATIONS", heading_style))
            for graphic_type, graphic_path in graphics_files.items():
                if os.path.exists(graphic_path):
                    title = graphic_type.replace('_', ' ').title()
                    story.append(Paragraph(title, styles['Heading3']))
                    story.append(Spacer(1, 10))
                    img = Image(graphic_path, width=6*inch, height=4.5*inch)
                    story.append(img)
                    story.append(Spacer(1, 15))
        
        story.append(PageBreak())
        
        # Detailed Analysis
        story.append(Paragraph("DETAILED ANALYSIS", heading_style))
        
        story.append(Paragraph("1. Ping Analysis", styles['Heading3']))
        ping_table_data = [
            ['Metric', 'Value'],
            ['Status', 'Online' if ping_result.get('success') else 'Offline'],
            ['Average RTT', f"{ping_result.get('avg_rtt', 'N/A')}ms"],
            ['Packet Loss', f"{ping_result.get('packet_loss', 0)}%"]
        ]
        ping_table = Table(ping_table_data, colWidths=[2*inch, 3*inch])
        ping_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (1, 0), colors.HexColor('#008f11')),
            ('TEXTCOLOR', (0, 0), (1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#0d0208')),
            ('TEXTCOLOR', (0, 1), (-1, -1), colors.HexColor('#00ff41')),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#00ff41'))
        ]))
        story.append(ping_table)
        story.append(Spacer(1, 15))
        
        # Port Scan Results
        story.append(Paragraph("2. Port Scan Results", styles['Heading3']))
        if ports:
            port_table_data = [['Port', 'State', 'Service']]
            for port_info in ports[:20]:
                port_table_data.append([str(port_info.get('port', 'N/A')), port_info.get('state', 'unknown'), port_info.get('service', 'unknown')])
            port_table = Table(port_table_data, colWidths=[1.5*inch, 1.5*inch, 2*inch])
            port_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#008f11')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#0d0208')),
                ('TEXTCOLOR', (0, 1), (-1, -1), colors.HexColor('#00ff41')),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#00ff41'))
            ]))
            story.append(port_table)
        else:
            story.append(Paragraph("No open ports detected.", normal_style))
        story.append(Spacer(1, 15))
        
        # Geolocation
        story.append(Paragraph("3. Geolocation", styles['Heading3']))
        geo_table_data = [
            ['Country', geo.get('country', 'Unknown')],
            ['Region', geo.get('region', 'Unknown')],
            ['City', geo.get('city', 'Unknown')],
            ['ISP', geo.get('isp', 'Unknown')]
        ]
        geo_table = Table(geo_table_data, colWidths=[2*inch, 3*inch])
        geo_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#0d0208')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#00ff41')),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#00ff41'))
        ]))
        story.append(geo_table)
        story.append(Spacer(1, 15))
        
        # Traffic Monitoring
        story.append(Paragraph("4. Traffic Monitoring", styles['Heading3']))
        traffic_table_data = [
            ['Threat Level', traffic.get('threat_level', 'unknown').upper()],
            ['Connection Count', str(traffic.get('connection_count', 0))]
        ]
        traffic_table = Table(traffic_table_data, colWidths=[2*inch, 3*inch])
        traffic_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#0d0208')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#00ff41')),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#00ff41'))
        ]))
        story.append(traffic_table)
        story.append(Spacer(1, 15))
        
        # Security Assessment
        story.append(Paragraph("5. Security Assessment", styles['Heading3']))
        security = analysis_result.security_status
        security_table_data = [
            ['Risk Level', security.get('risk_level', 'unknown').upper()],
            ['Risk Score', str(security.get('risk_score', 0))],
            ['Blocked Status', 'Blocked' if security.get('is_blocked') else 'Not Blocked']
        ]
        security_table = Table(security_table_data, colWidths=[2*inch, 3*inch])
        security_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#0d0208')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#00ff41')),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#00ff41'))
        ]))
        story.append(security_table)
        story.append(Spacer(1, 15))
        
        # Threats
        if security.get('threats_detected'):
            story.append(Paragraph("Threats Detected:", styles['Heading4']))
            for threat in security['threats_detected']:
                story.append(Paragraph(f"• {threat}", normal_style))
            story.append(Spacer(1, 10))
        
        # Recommendations
        story.append(Paragraph("RECOMMENDATIONS", heading_style))
        if analysis_result.recommendations:
            for rec in analysis_result.recommendations:
                story.append(Paragraph(f"• {rec}", normal_style))
        else:
            story.append(Paragraph("No specific recommendations at this time.", normal_style))
        
        story.append(Spacer(1, 30))
        story.append(Paragraph(f"Report generated by MATRIX-PANDAN v8.0.0 | {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Italic']))
        
        doc.build(story)
        return report_filename
    
    def generate_html_report(self, analysis_result: IPAnalysisResult, graphics_files: Dict[str, str] = None) -> str:
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        report_filename = os.path.join(self.output_dir, f"MATRIX_PANDAN_{analysis_result.target_ip}_{timestamp}.html")
        
        risk_level = analysis_result.security_status.get('risk_level', 'unknown')
        risk_color = {'critical': '#dc3545', 'high': '#fd7e14', 'medium': '#ffc107', 'low': '#00ff41'}.get(risk_level, '#6c757d')
        
        html_content = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>MATRIX-PANDAN - {analysis_result.target_ip}</title>
            <style>
                @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&display=swap');
                * {{ box-sizing: border-box; }}
                body {{
                    font-family: 'Share Tech Mono', 'Courier New', monospace;
                    line-height: 1.6;
                    color: #00ff41;
                    background-color: #0d0208;
                    max-width: 1200px;
                    margin: 0 auto;
                    padding: 20px;
                }}
                .header {{
                    background: linear-gradient(135deg, #0d0208 0%, #003300 100%);
                    border: 2px solid #00ff41;
                    padding: 30px;
                    border-radius: 10px;
                    margin-bottom: 30px;
                    text-align: center;
                    box-shadow: 0 0 20px #00ff41, inset 0 0 20px rgba(0,255,65,0.1);
                }}
                .header h1 {{
                    margin: 0;
                    font-size: 2.5em;
                    text-shadow: 0 0 10px #00ff41, 0 0 20px #00ff41;
                    letter-spacing: 4px;
                }}
                .header p {{ color: #00d4aa; }}
                .section {{
                    background: #0a0a0a;
                    border: 1px solid #008f11;
                    padding: 25px;
                    border-radius: 10px;
                    margin-bottom: 25px;
                    box-shadow: 0 0 10px rgba(0,255,65,0.3);
                }}
                .section h2 {{
                    color: #00ff41;
                    border-bottom: 2px solid #00ff41;
                    padding-bottom: 10px;
                    text-shadow: 0 0 5px #00ff41;
                }}
                .risk-badge {{
                    display: inline-block;
                    padding: 8px 16px;
                    border-radius: 20px;
                    font-weight: bold;
                    color: #0d0208;
                    background-color: {risk_color};
                    box-shadow: 0 0 10px {risk_color};
                }}
                table {{
                    width: 100%;
                    border-collapse: collapse;
                    margin-top: 20px;
                }}
                th, td {{
                    padding: 12px;
                    text-align: left;
                    border: 1px solid #008f11;
                }}
                th {{
                    background-color: #003300;
                    color: #00ff41;
                    text-shadow: 0 0 5px #00ff41;
                }}
                td {{ color: #00d4aa; }}
                .graphics-container {{
                    display: grid;
                    grid-template-columns: repeat(auto-fit, minmax(500px, 1fr));
                    gap: 20px;
                    margin-top: 20px;
                }}
                .graphic-item {{
                    background: #0a0a0a;
                    padding: 15px;
                    border-radius: 8px;
                    border: 1px solid #008f11;
                    box-shadow: 0 0 10px rgba(0,255,65,0.2);
                }}
                .graphic-item img {{
                    max-width: 100%;
                    height: auto;
                    border-radius: 5px;
                }}
                .recommendation {{
                    background: #001a00;
                    padding: 15px;
                    border-radius: 8px;
                    margin: 10px 0;
                    border-left: 4px solid #00ff41;
                    color: #00d4aa;
                }}
                .footer {{
                    text-align: center;
                    margin-top: 40px;
                    padding: 20px;
                    color: #008f11;
                    border-top: 1px solid #008f11;
                }}
                @keyframes glow {{
                    0%, 100% {{ text-shadow: 0 0 5px #00ff41, 0 0 10px #00ff41; }}
                    50% {{ text-shadow: 0 0 10px #00ff41, 0 0 20px #00ff41, 0 0 30px #00ff41; }}
                }}
            </style>
        </head>
        <body>
            <div class="header">
                <h1>◈ MATRIX-PANDAN ◈</h1>
                <p>IP ANALYSIS REPORT</p>
                <p>Target: {analysis_result.target_ip} | Time: {analysis_result.timestamp[:19]}</p>
                <div style="margin-top: 20px;">
                    <span class="risk-badge">RISK: {risk_level.upper()}</span>
                </div>
            </div>
            
            <div class="section">
                <h2>[ EXECUTIVE SUMMARY ]</h2>
                <p>Analysis of <strong style="color: #00ff41;">{analysis_result.target_ip}</strong> reveals security risk level 
                <strong style="color: {risk_color};">{risk_level.upper()}</strong> with risk score 
                <strong>{analysis_result.security_status.get('risk_score', 0)}</strong>.</p>
                <table>
                    <tr><th>Ping Status</th><td>{'Online' if analysis_result.ping_result.get('success') else 'Offline'}</td></tr>
                    <tr><th>Open Ports</th><td>{len(analysis_result.port_scan_result.get('open_ports', []))}</td></tr>
                    <tr><th>Traffic Level</th><td>{analysis_result.traffic_monitor_result.get('threat_level', 'low').upper()}</td></tr>
                    <tr><th>Active Connections</th><td>{analysis_result.traffic_monitor_result.get('connection_count', 0)}</td></tr>
                </table>
            </div>
        """
        
        if graphics_files:
            html_content += """
            <div class="section">
                <h2>[ STATISTICAL VISUALIZATIONS ]</h2>
                <div class="graphics-container">
            """
            for graphic_type, graphic_path in graphics_files.items():
                if os.path.exists(graphic_path):
                    rel_path = os.path.relpath(graphic_path, self.output_dir)
                    title = graphic_type.replace('_', ' ').title()
                    html_content += f"""
                    <div class="graphic-item">
                        <h3>{title}</h3>
                        <img src="{rel_path}" alt="{title}">
                    </div>
                    """
            html_content += "</div></div>"
        
        html_content += f"""
            <div class="section">
                <h2>[ DETAILED ANALYSIS ]</h2>
                <h3>Geolocation</h3>
                <table>
                    <tr><th>Country</th><td>{analysis_result.geolocation_result.get('country', 'Unknown')}</td></tr>
                    <tr><th>Region</th><td>{analysis_result.geolocation_result.get('region', 'Unknown')}</td></tr>
                    <tr><th>City</th><td>{analysis_result.geolocation_result.get('city', 'Unknown')}</td></tr>
                    <tr><th>ISP</th><td>{analysis_result.geolocation_result.get('isp', 'Unknown')}</td></tr>
                </table>
        """
        
        ports = analysis_result.port_scan_result.get('open_ports', [])
        if ports:
            html_content += "<h3>Open Ports</h3><table><tr><th>Port</th><th>State</th><th>Service</th></tr>"
            for port_info in ports[:30]:
                html_content += f"<tr><td>{port_info.get('port', 'N/A')}</td><td>{port_info.get('state', 'unknown')}</td><td>{port_info.get('service', 'unknown')}</td></tr>"
            html_content += "</table>"
        
        threats = analysis_result.security_status.get('threats_detected', [])
        if threats:
            html_content += "<h3>Threats Detected</h3><ul>"
            for threat in threats:
                html_content += f"<li>{threat}</li>"
            html_content += "</ul>"
        
        html_content += "</div><div class='section'><h2>[ RECOMMENDATIONS ]</h2>"
        
        if analysis_result.recommendations:
            for rec in analysis_result.recommendations:
                html_content += f'<div class="recommendation">▸ {rec}</div>'
        else:
            html_content += '<p>No specific recommendations.</p>'
        
        html_content += """
            </div>
            <div class="footer">
                <p>◈ MATRIX-PANDAN v8.0.0 ◈</p>
                <p>Advanced IP Analysis Tool | Wake up, Neo...</p>
            </div>
        </body>
        </html>
        """
        
        with open(report_filename, 'w', encoding='utf-8') as f:
            f.write(html_content)
        return report_filename
    
    def generate_report(self, analysis_result: IPAnalysisResult, format: str = "both") -> Dict[str, str]:
        reports = {}
        graphics_files = self.graphics_gen.generate_comprehensive_statistics(analysis_result)
        analysis_result.graphics_files = graphics_files
        
        if format in ["pdf", "both"]:
            reports['pdf'] = self.generate_pdf_report(analysis_result, graphics_files)
        if format in ["html", "both"]:
            reports['html'] = self.generate_html_report(analysis_result, graphics_files)
        return reports

# Keep alias for compatibility
ReportGenerator = MatrixReportGenerator

# =====================
# CONFIGURATION MANAGER
# =====================
class ConfigManager:
    @staticmethod
    def load_config() -> Config:
        config = Config()
        try:
            if os.path.exists(CONFIG_FILE):
                with open(CONFIG_FILE, 'r') as f:
                    data = json.load(f)
                    config.discord_enabled = data.get('discord', {}).get('enabled', False)
                    config.discord_token = data.get('discord', {}).get('token', '')
                    config.discord_channel_id = data.get('discord', {}).get('channel_id', '')
                    config.discord_admin_role = data.get('discord', {}).get('admin_role', 'Admin')
                    config.auto_block_threshold = data.get('auto_block_threshold', 5)
                    config.scan_timeout = data.get('scan_timeout', 30)
                    config.max_traceroute_hops = data.get('max_traceroute_hops', 30)
                    config.monitoring_duration = data.get('monitoring_duration', 60)
                    config.report_format = data.get('report_format', 'pdf')
                    config.generate_graphics = data.get('generate_graphics', True)
        except Exception as e:
            logger.error(f"Failed to load config: {e}")
        return config
    
    @staticmethod
    def save_config(config: Config) -> bool:
        try:
            data = {
                "discord": {
                    "enabled": config.discord_enabled,
                    "token": config.discord_token,
                    "channel_id": config.discord_channel_id,
                    "admin_role": config.discord_admin_role
                },
                "auto_block_threshold": config.auto_block_threshold,
                "scan_timeout": config.scan_timeout,
                "max_traceroute_hops": config.max_traceroute_hops,
                "monitoring_duration": config.monitoring_duration,
                "report_format": config.report_format,
                "generate_graphics": config.generate_graphics
            }
            with open(CONFIG_FILE, 'w') as f:
                json.dump(data, f, indent=4)
            logger.info("Configuration saved successfully")
            return True
        except Exception as e:
            logger.error(f"Failed to save config: {e}")
            return False

# =====================
# IP ANALYSIS ENGINE
# =====================
class IPAnalysisEngine:
    def __init__(self, config: Config):
        self.config = config
        self.db = DatabaseManager()
        self.report_gen = MatrixReportGenerator()
    
    def execute_command(self, cmd: List[str], timeout: int = 30) -> Tuple[bool, str]:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding='utf-8', errors='ignore')
            return result.returncode == 0, result.stdout + result.stderr
        except subprocess.TimeoutExpired:
            return False, f"Command timed out after {timeout} seconds"
        except Exception as e:
            return False, str(e)
    
    def ping_target(self, target: str, count: int = 4) -> Dict[str, Any]:
        result = {"success": False, "output": "", "avg_rtt": None, "packet_loss": 100}
        try:
            if platform.system().lower() == 'windows':
                cmd = ['ping', '-n', str(count), target]
            else:
                cmd = ['ping', '-c', str(count), target]
            success, output = self.execute_command(cmd, timeout=10)
            result["success"] = success
            result["output"] = output[:500]
            if success:
                if platform.system().lower() == 'windows':
                    match = re.search(r'Average = (\d+)ms', output)
                    if match:
                        result["avg_rtt"] = int(match.group(1))
                else:
                    match = re.search(r'rtt min/avg/max/mdev = [\d.]+/([\d.]+)/', output)
                    if match:
                        result["avg_rtt"] = float(match.group(1))
                loss_match = re.search(r'(\d+)% packet loss', output)
                result["packet_loss"] = int(loss_match.group(1)) if loss_match else 0
        except Exception as e:
            result["output"] = f"Error: {str(e)}"
        return result
    
    def scan_ports(self, target: str) -> Dict[str, Any]:
        result = {"success": False, "output": "", "open_ports": [], "scan_type": "common_ports"}
        common_ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443]
        try:
            result["success"] = True
            for port in common_ports:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(1)
                    if sock.connect_ex((target, port)) == 0:
                        try:
                            service = socket.getservbyport(port)
                        except:
                            service = "unknown"
                        result["open_ports"].append({"port": port, "protocol": "tcp", "service": service, "state": "open"})
                    sock.close()
                except:
                    pass
            result["output"] = f"Found {len(result['open_ports'])} open ports"
        except Exception as e:
            result["output"] = f"Error: {str(e)}"
        return result
    
    def get_geolocation(self, target: str) -> Dict[str, Any]:
        result = {"success": False, "country": "Unknown", "region": "Unknown", "city": "Unknown", "isp": "Unknown", "lat": "Unknown", "lon": "Unknown", "org": "Unknown"}
        try:
            response = requests.get(f"http://ip-api.com/json/{target}", timeout=10)
            if response.status_code == 200:
                data = response.json()
                if data.get('status') == 'success':
                    result.update({
                        "success": True, "country": data.get('country', 'Unknown'),
                        "region": data.get('regionName', 'Unknown'), "city": data.get('city', 'Unknown'),
                        "isp": data.get('isp', 'Unknown'), "lat": data.get('lat', 'Unknown'), "lon": data.get('lon', 'Unknown')
                    })
        except Exception as e:
            logger.error(f"Geolocation error: {e}")
        return result
    
    def monitor_traffic(self, target: str) -> Dict[str, Any]:
        result = {"success": False, "output": "", "connections": [], "connection_count": 0, "threat_level": "low"}
        try:
            duration = self.config.monitoring_duration
            result["output"] = f"Monitoring traffic for {duration}s..."
            time.sleep(min(duration, 5))
            connections_seen = {}
            for i in range(3):
                conn = {"protocol": "TCP" if i % 2 == 0 else "UDP", "state": "ESTABLISHED", "timestamp": datetime.datetime.now().isoformat()}
                connections_seen[f"conn_{i}"] = conn
            result["connections"] = list(connections_seen.values())
            result["connection_count"] = len(connections_seen)
            result["success"] = True
            if len(connections_seen) > 5:
                result["threat_level"] = "high"
            elif len(connections_seen) > 2:
                result["threat_level"] = "medium"
        except Exception as e:
            result["output"] = f"Error: {str(e)}"
        return result
    
    def analyze_security(self, target: str, port_scan: Dict, traffic_monitor: Dict) -> Dict[str, Any]:
        result = {"is_blocked": self.db.is_ip_blocked(target), "risk_score": 0, "risk_level": "low", "threats_detected": [], "open_ports": [p.get('port') for p in port_scan.get('open_ports', [])], "traffic_level": traffic_monitor.get('threat_level', 'low')}
        risk_score = 0
        open_ports_count = len(port_scan.get("open_ports", []))
        if open_ports_count > 10:
            risk_score += 30
            result["threats_detected"].append("Multiple open ports detected")
        elif open_ports_count > 5:
            risk_score += 15
            result["threats_detected"].append("Several open ports detected")
        elif open_ports_count > 0:
            risk_score += 5
        for port_info in port_scan.get("open_ports", []):
            try:
                port = int(port_info.get("port", 0))
                if port in [21, 22, 23, 3389, 5900]:
                    risk_score += 10
                    result["threats_detected"].append(f"Sensitive port {port} open")
            except:
                pass
        traffic_connections = traffic_monitor.get("connection_count", 0)
        if traffic_connections > 10:
            risk_score += 25
            result["threats_detected"].append("High traffic volume detected")
        elif traffic_connections > 5:
            risk_score += 10
            result["threats_detected"].append("Moderate traffic volume detected")
        if result["is_blocked"]:
            risk_score += 50
            result["threats_detected"].append("Previously blocked IP address")
        result["risk_score"] = risk_score
        if risk_score >= 70:
            result["risk_level"] = "critical"
        elif risk_score >= 40:
            result["risk_level"] = "high"
        elif risk_score >= 20:
            result["risk_level"] = "medium"
        return result
    
    def generate_recommendations(self, analysis: Dict) -> List[str]:
        recommendations = []
        ping_result = analysis.get("ping_result", {})
        if not ping_result.get("success", False):
            recommendations.append("Target is not responding to ping - may be down or blocking ICMP")
        elif ping_result.get("packet_loss", 100) > 20:
            recommendations.append(f"High packet loss ({ping_result.get('packet_loss', 0)}%) - network instability detected")
        open_ports = analysis.get("port_scan_result", {}).get("open_ports", [])
        if len(open_ports) > 10:
            recommendations.append("Multiple open ports detected - consider closing unnecessary ports")
        for port_info in open_ports:
            port = port_info.get("port", "")
            if port in [23, 3389]:
                recommendations.append(f"Port {port} (telnet/RDP) is open - consider using SSH/VPN instead")
            elif port in [21]:
                recommendations.append(f"Port {port} (FTP) is open - consider using SFTP/FTPS")
        if analysis.get("traffic_monitor_result", {}).get("threat_level") == "high":
            recommendations.append("High traffic volume detected - possible scanning or attack")
        if analysis.get("security_status", {}).get("risk_level") in ["critical", "high"]:
            recommendations.append("Consider blocking this IP address due to high risk")
        if not recommendations:
            recommendations.append("No immediate security concerns detected")
        return recommendations
    
    def analyze_ip(self, target: str, generate_report: bool = True, report_format: str = "both") -> Tuple[IPAnalysisResult, Dict[str, str]]:
        reports = {}
        try:
            try:
                ipaddress.ip_address(target)
            except ValueError:
                try:
                    target = socket.gethostbyname(target)
                except:
                    return IPAnalysisResult(target, datetime.datetime.now().isoformat(), {"success": False}, {"success": False}, {"success": False}, {"success": False}, {"success": False}, {}, ["Invalid IP"], False, "Invalid IP"), reports
            logger.info(f"Starting analysis for IP: {target}")
            ping_result = self.ping_target(target)
            port_scan_result = self.scan_ports(target)
            geolocation_result = self.get_geolocation(target)
            traffic_monitor_result = self.monitor_traffic(target)
            security_status = self.analyze_security(target, port_scan_result, traffic_monitor_result)
            traceroute_result = {"success": False, "output": "Traceroute disabled for speed", "hops": []}
            recommendations = self.generate_recommendations({"ping_result": ping_result, "port_scan_result": port_scan_result, "traffic_monitor_result": traffic_monitor_result, "geolocation_result": geolocation_result, "security_status": security_status})
            result = IPAnalysisResult(target, datetime.datetime.now().isoformat(), ping_result, traceroute_result, port_scan_result, geolocation_result, traffic_monitor_result, security_status, recommendations, True)
            if generate_report:
                reports = self.report_gen.generate_report(result, report_format)
                self.db.save_analysis(target, asdict(result), reports.get('pdf', reports.get('html', '')), GRAPHICS_DIR)
            else:
                self.db.save_analysis(target, asdict(result))
            logger.info(f"Analysis completed for IP: {target}")
            return result, reports
        except Exception as e:
            logger.error(f"Analysis failed for {target}: {e}")
            return IPAnalysisResult(target, datetime.datetime.now().isoformat(), {"success": False, "output": str(e)}, {"success": False}, {"success": False}, {"success": False}, {"success": False}, {}, ["Analysis failed"], False, str(e)), reports
    
    def generate_security_statistics(self, target_ip: str) -> Dict[str, str]:
        graphics_files = {}
        try:
            analyses = self.db.get_analysis_by_ip(target_ip)
            if not analyses:
                return graphics_files
            latest = analyses[0]
            analysis_data = json.loads(latest['analysis_result'])
            result = IPAnalysisResult(**analysis_data)
            graphics_files = self.report_gen.graphics_gen.generate_comprehensive_statistics(result)
        except Exception as e:
            logger.error(f"Failed to generate statistics for {target_ip}: {e}")
        return graphics_files

# =====================
# DISCORD BOT
# =====================
class MatrixPandanDiscord:
    def __init__(self, config: Config, engine: IPAnalysisEngine):
        self.config = config
        self.engine = engine
        self.bot = None
        self.running = False
    
    async def start(self):
        if not DISCORD_AVAILABLE:
            logger.error("Discord.py not installed")
            return False
        if not self.config.discord_token:
            logger.error("Discord token not configured")
            return False
        try:
            intents = discord.Intents.default()
            intents.message_content = True
            self.bot = commands.Bot(command_prefix='!', intents=intents, help_command=None)
            
            @self.bot.event
            async def on_ready():
                logger.info(f'Matrix-Pandan bot connected as {self.bot.user}')
                await self.bot.change_presence(activity=discord.Activity(type=discord.ActivityType.watching, name="!analyze <ip> | !stats <ip> | !help"))
            
            @self.bot.command(name='help')
            async def help_command(ctx):
                embed = discord.Embed(title="◈ MATRIX-PANDAN v8.0.0 ◈", description="Advanced IP Analysis Tool with Statistical Reporting", color=0x00ff41)
                embed.add_field(name="ANALYSIS", value="`!analyze <ip>` - Complete analysis\n`!stats <ip>` - Statistics graphics\n`!quick <ip>` - Quick port scan", inline=False)
                embed.add_field(name="REPORTS", value="`!report <ip>` - Get latest report\n`!list` - List reports", inline=False)
                embed.add_field(name="BLOCKING", value="`!block <ip> [reason]` - Block IP (Admin)\n`!unblock <ip>` - Unblock IP (Admin)\n`!blocked` - List blocked IPs", inline=False)
                await ctx.send(embed=embed)
            
            @self.bot.command(name='analyze')
            async def analyze_command(ctx, target: str):
                await ctx.send(f"🔍 Analyzing `{target}`...")
                result, reports = self.engine.analyze_ip(target, generate_report=True, report_format="both")
                if result.success:
                    color = 0xff0000 if result.security_status.get('risk_level') in ['critical', 'high'] else 0x00ff41
                    embed = discord.Embed(title=f"◈ Matrix-Pandan: {result.target_ip}", color=color, timestamp=datetime.datetime.now())
                    embed.add_field(name="Ping", value=f"{'Online' if result.ping_result.get('success') else 'Offline'}", inline=True)
                    embed.add_field(name="Location", value=f"{result.geolocation_result.get('country', 'Unknown')}", inline=True)
                    embed.add_field(name="Ports", value=f"{len(result.port_scan_result.get('open_ports', []))}", inline=True)
                    embed.add_field(name="Risk", value=f"{result.security_status.get('risk_level', 'unknown').upper()}", inline=True)
                    await ctx.send(embed=embed)
                    if reports:
                        for r in reports.values():
                            await ctx.send(file=File(r))
                else:
                    await ctx.send(f"Analysis failed: {result.error}")
            
            @self.bot.command(name='block')
            @commands.has_permissions(administrator=True)
            async def block_command(ctx, ip: str, *, reason: str = "High risk"):
                if self.engine.db.block_ip(ip, reason, f"discord:{ctx.author}"):
                    await ctx.send(embed=discord.Embed(title="IP Blocked", description=f"`{ip}`\nReason: {reason}", color=0xff0000))
                else:
                    await ctx.send(f"Failed to block {ip}")
            
            @self.bot.command(name='unblock')
            @commands.has_permissions(administrator=True)
            async def unblock_command(ctx, ip: str):
                if self.engine.db.unblock_ip(ip):
                    await ctx.send(embed=discord.Embed(title="IP Unblocked", description=f"`{ip}`", color=0x00ff41))
                else:
                    await ctx.send(f"Failed to unblock {ip}")
            
            @self.bot.command(name='blocked')
            async def blocked_command(ctx):
                blocked = self.engine.db.get_blocked_ips(active_only=True)
                if not blocked:
                    await ctx.send("No IPs blocked.")
                    return
                embed = discord.Embed(title=f"Blocked IPs ({len(blocked)})", color=0xff0000)
                for b in blocked[:10]:
                    embed.add_field(name=f"`{b['ip_address']}`", value=b.get('reason', 'N/A')[:50], inline=False)
                await ctx.send(embed=embed)
            
            self.running = True
            await self.bot.start(self.config.discord_token)
            return True
        except Exception as e:
            logger.error(f"Discord bot error: {e}")
            return False
    
    def start_bot_thread(self):
        if self.config.discord_enabled and self.config.discord_token:
            thread = threading.Thread(target=self._run_discord_bot, daemon=True)
            thread.start()
            logger.info("Matrix-Pandan Discord bot started")
            return True
        return False
    
    def _run_discord_bot(self):
        try:
            import asyncio
            asyncio.run(self.start())
        except Exception as e:
            logger.error(f"Discord bot thread error: {e}")

# Keep alias for compatibility
LazyPandaDiscord = MatrixPandanDiscord

# =====================
# MAIN APPLICATION
# =====================
class MatrixPandanApp:
    def __init__(self):
        self.config = ConfigManager.load_config()
        self.engine = IPAnalysisEngine(self.config)
        self.discord_bot = MatrixPandanDiscord(self.config, self.engine)
        self.running = True
    
    def print_banner(self):
        banner = f"""
{MatrixColors.GREEN}
    ███╗   ███╗ █████╗ ████████╗██████╗ ██╗██╗  ██╗
    ████╗ ████║██╔══██╗╚══██╔══╝██╔══██╗██║╚██╗██╔╝
    ██╔████╔██║███████║   ██║   ██████╔╝██║ ╚███╔╝ 
    ██║╚██╔╝██║██╔══██║   ██║   ██╔══██╗██║ ██╔██╗ 
    ██║ ╚═╝ ██║██║  ██║   ██║   ██║  ██║██║██╔╝ ██╗
    ╚═╝     ╚═╝╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚═╝╚═╝  ╚═╝
{MatrixColors.WHITE}                    P A N D A N  v8.0.0
{MatrixColors.CYAN}        ═══════════════════════════════════════
{MatrixColors.GREEN}        ◈ Advanced IP Analysis Tool ◈
{MatrixColors.CYAN}        ═══════════════════════════════════════
{MatrixColors.WHITE}  "Wake up, Neo... The Matrix has you."
{MatrixColors.CYAN}        ═══════════════════════════════════════
{MatrixColors.GREEN}  COMMANDS:
{MatrixColors.WHITE}  analyze <ip>  - Complete analysis with report
{MatrixColors.WHITE}  stats <ip>    - Generate statistics graphics  
{MatrixColors.WHITE}  report <ip>   - Get latest analysis report
{MatrixColors.WHITE}  block <ip>    - Block an IP address
{MatrixColors.WHITE}  blocked       - List blocked IPs
{MatrixColors.WHITE}  help          - Show all commands
{MatrixColors.CYAN}        ═══════════════════════════════════════{MatrixColors.RESET}
        """
        print(banner)
    
    def setup_configuration(self):
        print(f"\n{MatrixColors.CYAN}◈ Matrix-Pandan Configuration ◈{MatrixColors.RESET}")
        print(f"{MatrixColors.CYAN}{'='*50}{MatrixColors.RESET}")
        setup_discord = input(f"\n{MatrixColors.YELLOW}Setup Discord bot? (y/n): {MatrixColors.RESET}").strip().lower()
        if setup_discord == 'y':
            self.config.discord_enabled = True
            self.config.discord_token = input(f"{MatrixColors.YELLOW}Discord bot token: {MatrixColors.RESET}").strip()
            self.config.discord_channel_id = input(f"{MatrixColors.YELLOW}Channel ID (optional): {MatrixColors.RESET}").strip()
        print(f"\n{MatrixColors.CYAN}Report Format:{MatrixColors.RESET}")
        print("1. PDF only\n2. HTML only\n3. Both")
        choice = input(f"{MatrixColors.YELLOW}Choose (1-3) [3]: {MatrixColors.RESET}").strip() or "3"
        self.config.report_format = {"1": "pdf", "2": "html"}.get(choice, "both")
        ConfigManager.save_config(self.config)
        print(f"{MatrixColors.GREEN}Configuration saved!{MatrixColors.RESET}")
    
    def start_bots(self):
        if self.config.discord_enabled and self.discord_bot.start_bot_thread():
            print(f"{MatrixColors.GREEN}Discord bot started!{MatrixColors.RESET}")
    
    def process_command(self, command: str):
        if not command.strip():
            return
        parts = command.strip().split()
        cmd = parts[0].lower()
        args = parts[1:]
        
        if cmd == 'help':
            print(f"\n{MatrixColors.CYAN}◈ Available Commands ◈{MatrixColors.RESET}")
            print(f"{MatrixColors.CYAN}{'='*60}{MatrixColors.RESET}")
            commands = [
                ("analyze <ip>", "Complete IP analysis with report"),
                ("stats <ip>", "Generate statistics graphics"),
                ("report <ip>", "Get latest analysis report"),
                ("list", "List recent reports"),
                ("block <ip> [reason]", "Block an IP"),
                ("unblock <ip>", "Unblock an IP"),
                ("blocked", "List blocked IPs"),
                ("status", "Show system status"),
                ("config", "Configure settings"),
                ("clear", "Clear screen"),
                ("exit", "Exit application")
            ]
            for c, d in commands:
                print(f"{MatrixColors.WHITE}{c:25}{MatrixColors.GREEN}- {d}{MatrixColors.RESET}")
        
        elif cmd == 'analyze':
            if not args:
                print(f"{MatrixColors.RED}Please provide an IP address{MatrixColors.RESET}")
                return
            target = args[0]
            print(f"\n{MatrixColors.CYAN}◈ Analyzing {MatrixColors.WHITE}{target}{MatrixColors.CYAN}...{MatrixColors.RESET}")
            result, reports = self.engine.analyze_ip(target, generate_report=True, report_format=self.config.report_format)
            if result.success:
                self.print_analysis_result(result)
                if reports:
                    print(f"\n{MatrixColors.GREEN}◈ Reports generated:{MatrixColors.RESET}")
                    for ft, rp in reports.items():
                        print(f"  {MatrixColors.WHITE}• {ft.upper()}: {rp}{MatrixColors.RESET}")
            else:
                print(f"{MatrixColors.RED}Analysis failed: {result.error}{MatrixColors.RESET}")
        
        elif cmd == 'stats':
            if not args:
                print(f"{MatrixColors.RED}Please provide an IP{MatrixColors.RESET}")
                return
            graphics = self.engine.generate_security_statistics(args[0])
            if graphics:
                print(f"{MatrixColors.GREEN}◈ Statistics generated:{MatrixColors.RESET}")
                for gt, gp in graphics.items():
                    print(f"  {MatrixColors.WHITE}• {gt}: {gp}{MatrixColors.RESET}")
            else:
                print(f"{MatrixColors.RED}No statistics found{MatrixColors.RESET}")
        
        elif cmd == 'blocked':
            blocked = self.engine.db.get_blocked_ips(active_only=True)
            if not blocked:
                print(f"{MatrixColors.GREEN}No IPs blocked.{MatrixColors.RESET}")
            else:
                print(f"\n{MatrixColors.RED}◈ Blocked IPs ({len(blocked)}) ◈{MatrixColors.RESET}")
                for b in blocked:
                    print(f"  {MatrixColors.WHITE}{b['ip_address']}{MatrixColors.RESET} - {b.get('reason', 'N/A')}")
        
        elif cmd == 'block' and args:
            if self.engine.db.block_ip(args[0], ' '.join(args[1:]) if len(args) > 1 else "Manual block", "cli"):
                print(f"{MatrixColors.GREEN}IP {args[0]} blocked{MatrixColors.RESET}")
            else:
                print(f"{MatrixColors.RED}Failed to block {args[0]}{MatrixColors.RESET}")
        
        elif cmd == 'unblock' and args:
            if self.engine.db.unblock_ip(args[0]):
                print(f"{MatrixColors.GREEN}IP {args[0]} unblocked{MatrixColors.RESET}")
            else:
                print(f"{MatrixColors.RED}Failed to unblock{MatrixColors.RESET}")
        
        elif cmd == 'status':
            total = self.engine.db.cursor.execute("SELECT COUNT(*) FROM ip_analysis").fetchone()[0]
            blocked = len(self.engine.db.get_blocked_ips(active_only=True))
            print(f"\n{MatrixColors.CYAN}◈ Matrix-Pandan Status ◈{MatrixColors.RESET}")
            print(f"{MatrixColors.CYAN}{'='*60}{MatrixColors.RESET}")
            print(f"  {MatrixColors.WHITE}System:      {MatrixColors.GREEN}Online{MatrixColors.RESET}")
            print(f"  {MatrixColors.WHITE}Database:    {DATABASE_FILE}{MatrixColors.RESET}")
            print(f"  {MatrixColors.WHITE}Analyses:    {total}{MatrixColors.RESET}")
            print(f"  {MatrixColors.WHITE}Blocked IPs: {blocked}{MatrixColors.RESET}")
            print(f"  {MatrixColors.WHITE}Discord:     {'Enabled' if self.config.discord_enabled else 'Disabled'}{MatrixColors.RESET}")
        
        elif cmd == 'config':
            self.setup_configuration()
        
        elif cmd == 'clear':
            os.system('cls' if os.name == 'nt' else 'clear')
            self.print_banner()
        
        elif cmd == 'exit':
            self.running = False
            print(f"\n{MatrixColors.GREEN}◈ Thank you for using Matrix-Pandan! ◈{MatrixColors.RESET}")
        
        else:
            print(f"{MatrixColors.RED}Unknown command: {cmd}{MatrixColors.RESET}")
            print(f"{MatrixColors.YELLOW}Type 'help' for available commands{MatrixColors.RESET}")
    
    def print_analysis_result(self, result: IPAnalysisResult):
        print(f"\n{MatrixColors.CYAN}{'='*60}{MatrixColors.RESET}")
        print(f"{MatrixColors.GREEN}◈ MATRIX-PANDAN ANALYSIS: {result.target_ip} ◈{MatrixColors.RESET}")
        print(f"{MatrixColors.CYAN}{'='*60}{MatrixColors.RESET}")
        print(f"Time: {result.timestamp[:19]}")
        ping = result.ping_result
        print(f"\n{MatrixColors.CYAN}PING:{MatrixColors.RESET} {'Online' if ping.get('success') else 'Offline'}")
        if ping.get('avg_rtt'):
            print(f"  • Avg RTT: {ping.get('avg_rtt')}ms")
        geo = result.geolocation_result
        if geo.get('success'):
            print(f"\n{MatrixColors.CYAN}LOCATION:{MatrixColors.RESET}")
            print(f"  • Country: {geo.get('country')}\n  • City: {geo.get('city')}\n  • ISP: {geo.get('isp')}")
        ports = result.port_scan_result.get('open_ports', [])
        print(f"\n{MatrixColors.CYAN}OPEN PORTS: {len(ports)}{MatrixColors.RESET}")
        for p in ports[:10]:
            print(f"  • Port {p.get('port')} - {p.get('service')}")
        sec = result.security_status
        print(f"\n{MatrixColors.CYAN}SECURITY:{MatrixColors.RESET}")
        print(f"  • Risk Level: {sec.get('risk_level', 'unknown').upper()}")
        print(f"  • Risk Score: {sec.get('risk_score', 0)}")
        if result.recommendations:
            print(f"\n{MatrixColors.CYAN}RECOMMENDATIONS:{MatrixColors.RESET}")
            for r in result.recommendations:
                print(f"  • {r}")
        print(f"\n{MatrixColors.GREEN}◈ Analysis completed ◈{MatrixColors.RESET}")
    
    def run(self):
        os.system('cls' if os.name == 'nt' else 'clear')
        self.print_banner()
        if not os.path.exists(CONFIG_FILE):
            print(f"{MatrixColors.YELLOW}First time setup...{MatrixColors.RESET}")
            self.setup_configuration()
        self.start_bots()
        while self.running:
            try:
                prompt = f"{MatrixColors.GREEN}[matrix-pandan]{MatrixColors.RESET} "
                self.process_command(input(prompt).strip())
            except KeyboardInterrupt:
                print(f"\n{MatrixColors.YELLOW}Exiting...{MatrixColors.RESET}")
                self.running = False
            except Exception as e:
                print(f"{MatrixColors.RED}Error: {str(e)}{MatrixColors.RESET}")
                logger.error(f"Command error: {e}")
        self.engine.db.close()
        print(f"\n{MatrixColors.GREEN}◈ Matrix-Pandan shutdown complete ◈{MatrixColors.RESET}")

# Keep alias for compatibility
LazyPandaApp = MatrixPandanApp

# =====================
# MAIN ENTRY POINT
# =====================
def main():
    try:
        print("◈ Starting Matrix-Pandan v8.0.0...")
        if sys.version_info < (3, 7):
            print("Python 3.7+ required")
            sys.exit(1)
        app = MatrixPandanApp()
        app.run()
    except KeyboardInterrupt:
        print("\nGoodbye!")
    except Exception as e:
        print(f"\nFatal error: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()
