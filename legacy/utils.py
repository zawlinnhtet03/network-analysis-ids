import base64
import io
import threading
import pandas as pd
import streamlit as st
from scapy.all import sniff

def get_download_link(df, filename, text, format_type="CSV"):
    """Generate download link for data export"""
    try:
        if format_type == "CSV":
            data = df.to_csv(index=False)
            mime_type = "text/csv"
            file_extension = "csv"
        elif format_type == "JSON":
            data = df.to_json(orient='records', indent=2)
            mime_type = "application/json"
            file_extension = "json"
        elif format_type == "Excel":
            # For Excel, we need to use BytesIO
            buffer = io.BytesIO()
            with pd.ExcelWriter(buffer, engine='openpyxl') as writer:
                df.to_excel(writer, index=False, sheet_name='IDS_Report')
            buffer.seek(0)
            data = buffer.getvalue()
            mime_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            file_extension = "xlsx"
        else:
            # Default to CSV
            data = df.to_csv(index=False)
            mime_type = "text/csv"
            file_extension = "csv"
        
        # Update filename with correct extension
        if not filename.endswith(f".{file_extension}"):
            filename = filename.replace(".csv", f".{file_extension}")
        
        if format_type == "Excel":
            # For Excel, encode bytes directly
            b64 = base64.b64encode(data).decode()
        else:
            # For CSV and JSON, encode string
            b64 = base64.b64encode(data.encode()).decode()
        
        href = f'<a href="data:{mime_type};base64,{b64}" download="{filename}">{text}</a>'
        return href
    except Exception as e:
        st.error(f"Export error: {e}")
        return ""

def start_sniffing(processor, stop_event):
    """Start packet capture in a separate thread"""
    def _sniff():
        sniff(prn=processor.process_packet, store=False, stop_filter=lambda x: stop_event.is_set())
    t = threading.Thread(target=_sniff, daemon=True)
    t.start()
    return t
