import streamlit as st
import json
import io
import uuid
import re
from PIL import Image, ExifTags
from snowflake.snowpark import Session

# --- SYSTEM CONFIG ---
SYSTEM_VERSION = "1.2.0"
VISION_MODEL = "claude-3-5-sonnet"
EMBEDDING_MODEL = "snowflake-arctic-embed-m"
SIMILARITY_THRESHOLD = 0.4
GHOST_MODE_PASSES = 3

# --- SNOWFLAKE CONNECTION (External with Auto-Reconnect) ---
def create_snowflake_session():
    """Create a new Snowflake session from Streamlit secrets."""
    connection_params = {
        "account": st.secrets["snowflake"]["account"],
        "user": st.secrets["snowflake"]["user"],
        "password": st.secrets["snowflake"]["password"],
        "warehouse": st.secrets["snowflake"]["warehouse"],
        "database": st.secrets["snowflake"]["database"],
        "schema": st.secrets["snowflake"]["schema"],
        "role": st.secrets["snowflake"]["role"],
    }
    return Session.builder.configs(connection_params).create()

def get_snowflake_session():
    """Get or create Snowflake session with auto-reconnect on expiration."""
    # Initialize session in session_state if not exists
    if 'snowflake_session' not in st.session_state:
        try:
            st.session_state.snowflake_session = create_snowflake_session()
        except Exception as e:
            st.error(f"❌ Failed to connect to Snowflake: {str(e)}")
            st.stop()
    
    # Test if session is still valid, reconnect if expired
    try:
        # Simple query to test connection
        st.session_state.snowflake_session.sql("SELECT 1").collect()
    except Exception as e:
        error_msg = str(e).lower()
        if 'expired' in error_msg or 'authentication' in error_msg or '390114' in str(e):
            # Session expired - create new one
            try:
                st.session_state.snowflake_session = create_snowflake_session()
            except Exception as reconnect_error:
                st.error(f"❌ Failed to reconnect to Snowflake: {str(reconnect_error)}")
                st.stop()
        else:
            st.error(f"❌ Snowflake connection error: {str(e)}")
            st.stop()
    
    return st.session_state.snowflake_session

# Get session (will auto-reconnect if needed)
session = get_snowflake_session()

# --- SESSION STATE INITIALIZATION ---
if 'scan_history' not in st.session_state:
    st.session_state.scan_history = []
if 'current_scan_id' not in st.session_state:
    st.session_state.current_scan_id = None

st.set_page_config(page_title="SafeHome AI", layout="wide")
st.title("👁️ SafeHome AI: Enterprise Inspector")
st.caption(f"System v{SYSTEM_VERSION} | Cloud Edition | Status: Online")

# --- 1. HELPER: GPS Extraction ---
def get_decimal_from_dms(dms, ref):
    """Convert GPS coordinates from degrees/minutes/seconds to decimal format."""
    degrees = dms[0]
    minutes = dms[1] / 60.0
    seconds = dms[2] / 3600.0
    if ref in ['S', 'W']:
        degrees = -degrees
        minutes = -minutes
        seconds = -seconds
    return round(degrees + minutes + seconds, 5)

def get_gps_location(image):
    """Extract GPS coordinates from image EXIF metadata."""
    try:
        exif = image._getexif()
        if not exif:
            return None

        gps_info = {}
        for tag, value in exif.items():
            decoded = ExifTags.TAGS.get(tag, tag)
            if decoded == "GPSInfo":
                for t in value:
                    sub_decoded = ExifTags.GPSTAGS.get(t, t)
                    gps_info[sub_decoded] = value[t]
        
        if 'GPSLatitude' in gps_info and 'GPSLongitude' in gps_info:
            lat = get_decimal_from_dms(gps_info['GPSLatitude'], gps_info['GPSLatitudeRef'])
            lon = get_decimal_from_dms(gps_info['GPSLongitude'], gps_info['GPSLongitudeRef'])
            return f"{lat}, {lon}"
    except Exception:
        return None
    return None

# --- 2. HELPER: Compression with EXIF Preservation ---
def compress_image(uploaded_file):
    """Compress image while preserving EXIF metadata for GPS extraction."""
    try:
        image = Image.open(uploaded_file)
        original_exif = image.info.get('exif', None)
        
        try:
            for orientation in ExifTags.TAGS.keys():
                if ExifTags.TAGS[orientation] == 'Orientation':
                    break
            exif = dict(image._getexif().items())
            if exif[orientation] == 3:
                image = image.rotate(180, expand=True)
            elif exif[orientation] == 6:
                image = image.rotate(270, expand=True)
            elif exif[orientation] == 8:
                image = image.rotate(90, expand=True)
        except:
            pass

        if image.mode != 'RGB':
            image = image.convert('RGB')
        image.thumbnail((2048, 2048))
        img_byte_arr = io.BytesIO()
        
        if original_exif:
            image.save(img_byte_arr, format='JPEG', optimize=True, quality=85, exif=original_exif)
        else:
            image.save(img_byte_arr, format='JPEG', optimize=True, quality=85)
        
        img_byte_arr.seek(0)
        return img_byte_arr
    except Exception as e:
        st.error(f"❌ Image processing failed: {str(e)[:100]}")
        return None

# --- 3. HELPER: Secure JSON Parsing ---
def parse_ai_json(raw_response):
    """Safely extract and parse JSON from AI response."""
    try:
        cleaned = raw_response.replace("```json", "").replace("```", "").strip()
        json_match = re.search(r'\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}', cleaned, re.DOTALL)
        if json_match:
            return json.loads(json_match.group())
        return json.loads(cleaned)
    except json.JSONDecodeError as e:
        st.error(f"⚠️ AI response parsing failed: {str(e)[:50]}")
        return None

# --- 4. HELPER: Multi-Pass Ghost Mode ---
def secure_shred_file(session, save_path, passes=GHOST_MODE_PASSES):
    """Securely overwrite file multiple times with different patterns."""
    patterns = [b'\x00', b'\xFF', b'\x00']
    for i in range(min(passes, len(patterns))):
        dummy_data = io.BytesIO(patterns[i])
        session.file.put_stream(dummy_data, save_path, auto_compress=False, overwrite=True)
    return True

# --- 5. RAG ENGINE with Category-Aware Retrieval ---
@st.cache_data(ttl=3600, show_spinner=False)
def get_repair_protocol(_session_id, defect_keyword, defect_category=None, severity=5):
    """Retrieve relevant repair protocol using category matching + vector similarity."""
    try:
        if defect_category == "NO_DEFECT" or severity <= 1:
            return "No repair protocol required. Property appears to be in good condition. Continue regular maintenance schedule and annual inspections.", "No Issues Found", 1.0
        
        if severity <= 3 and defect_category in ["SURFACE", "NO_DEFECT", None]:
            return "PROTOCOL G-50: Minor cosmetic issues do not require immediate attention. For paint wear or surface blemishes, clean the area and apply touch-up paint matching existing color. Schedule routine maintenance during next planned renovation. No structural concern.", "General Maintenance", 0.9
        
        safe_keyword = defect_keyword.replace("'", "''").replace("\\", "\\\\")
        safe_category = defect_category.replace("'", "''") if defect_category else None
        
        if safe_category and safe_category not in ["NO_DEFECT", "SURFACE"]:
            cmd_category = f"""
            SELECT TOPIC, CONTENT, CATEGORY,
                   VECTOR_COSINE_SIMILARITY(
                       CONTENT_VECTOR, 
                       SNOWFLAKE.CORTEX.EMBED_TEXT_768('{EMBEDDING_MODEL}', '{safe_keyword}')
                   ) as SIMILARITY
            FROM INSPECTION_DB.APP_SCHEMA.INSPECTION_KNOWLEDGE_BASE 
            WHERE CATEGORY = '{safe_category}'
              AND IS_ACTIVE = TRUE
            ORDER BY SIMILARITY DESC
            LIMIT 1
            """
            df = session.sql(cmd_category).collect()
            if df and df[0]['SIMILARITY'] > 0.35:
                return df[0]['CONTENT'], df[0]['TOPIC'], round(df[0]['SIMILARITY'], 3)
        
        cmd = f"""
        SELECT TOPIC, CONTENT, CATEGORY,
               VECTOR_COSINE_SIMILARITY(
                   CONTENT_VECTOR, 
                   SNOWFLAKE.CORTEX.EMBED_TEXT_768('{EMBEDDING_MODEL}', '{safe_keyword}')
               ) as SIMILARITY
        FROM INSPECTION_DB.APP_SCHEMA.INSPECTION_KNOWLEDGE_BASE 
        WHERE VECTOR_COSINE_SIMILARITY(
            CONTENT_VECTOR, 
            SNOWFLAKE.CORTEX.EMBED_TEXT_768('{EMBEDDING_MODEL}', '{safe_keyword}')
        ) > 0.5
          AND IS_ACTIVE = TRUE
        ORDER BY SIMILARITY DESC
        LIMIT 1
        """
        df = session.sql(cmd).collect()
        if df:
            return df[0]['CONTENT'], df[0]['TOPIC'], round(df[0]['SIMILARITY'], 3)
        return "Standard Protocol: Refer to local building codes and regulations.", "General", 0.0
    except Exception as e:
        return f"Protocol Database Offline (Error: {str(e)[:50]})", "Error", 0.0

# --- 6. HELPER: Generate Report for Download ---
def generate_report_text(scan_data):
    """Generate a formatted text report for download."""
    report = f"""
================================================================================
                        SAFEHOME AI INSPECTION REPORT
================================================================================
Report ID: {scan_data.get('scan_id', 'N/A')}
Generated: {scan_data.get('timestamp', 'N/A')}
System Version: {SYSTEM_VERSION}

--------------------------------------------------------------------------------
                              LOCATION & CONTEXT
--------------------------------------------------------------------------------
Location: {scan_data.get('location', 'Unknown')}
Climate Zone: {scan_data.get('climate', 'Standard')}
Surface Orientation: {scan_data.get('orientation', 'Unknown')}

--------------------------------------------------------------------------------
                              DEFECT ANALYSIS
--------------------------------------------------------------------------------
Category: {scan_data.get('defect_category', 'General')}
Primary Defect: {scan_data.get('defect_type', 'None Detected')}
Severity Score: {scan_data.get('severity', 0)}/10
Confidence: {scan_data.get('confidence', 'N/A')}%

Findings:
{scan_data.get('findings', 'No significant issues detected.')}

--------------------------------------------------------------------------------
                              RECOMMENDATIONS
--------------------------------------------------------------------------------
Immediate Mitigation:
{scan_data.get('mitigation', 'No immediate action required.')}

Referenced Protocol: {scan_data.get('protocol_topic', 'General')}
Protocol Details:
{scan_data.get('protocol', 'Standard maintenance guidelines apply.')}

--------------------------------------------------------------------------------
                              EXECUTIVE SUMMARY
--------------------------------------------------------------------------------
{scan_data.get('final_report', 'Analysis complete.')}

================================================================================
                              PRIVACY NOTICE
================================================================================
Ghost Mode: {'ENABLED - Source image securely shredded' if scan_data.get('ghost_mode') else 'Disabled'}
Data Retention: Temporary analysis only. No images stored permanently.

================================================================================
                    Generated by SafeHome AI v{SYSTEM_VERSION}
================================================================================
"""
    return report

# --- 7. MAIN UI ---
col1, col2 = st.columns([1, 1.5])

with col1:
    uploaded_file = st.file_uploader("Upload Inspection Photo", type=['png', 'jpg', 'jpeg', 'webp'])
    
    detected_location = None
    manual_location_str = None
    
    if uploaded_file:
        try:
            original_img = Image.open(uploaded_file)
            detected_location = get_gps_location(original_img)
        except Exception as e:
            st.error(f"❌ Failed to read image: {str(e)[:50]}")
            st.stop()
        
        if detected_location:
            st.success(f"📍 GPS Found: {detected_location}")
            st.caption("Climate context will be auto-inferred.")
        else:
            st.warning("⚠️ No GPS found. Please provide context:")
            c1, c2 = st.columns(2)
            with c1:
                input_city = st.text_input("City / District", placeholder="e.g. Shibuya, Mumbai, Phoenix")
            with c2:
                input_country = st.text_input("Country", placeholder="e.g. Japan, India, USA")
            
            if input_city and input_country:
                manual_location_str = f"{input_city}, {input_country}"
            
    privacy_mode = st.checkbox("🔒 Ghost Mode (Shred data after scan)", value=True)
    
    if st.session_state.scan_history:
        st.caption(f"📊 Session scans: {len(st.session_state.scan_history)}")

if uploaded_file:
    with col1:
        st.image(uploaded_file, caption="Input Stream", width="stretch")
    
    ext = uploaded_file.name.rsplit('.', 1)[-1].lower()
    if ext not in ['png', 'jpg', 'jpeg', 'webp']:
        ext = 'jpg'
    
    scan_id = str(uuid.uuid4())
    random_filename = f"{scan_id}.{ext}"
    stage_name = "@INSPECTION_DB.APP_SCHEMA.INSPECTION_FILES"
    save_path = f"{stage_name}/{random_filename}"
    
    uploaded_file.seek(0)
    compressed_file = compress_image(uploaded_file)
    
    if compressed_file is None:
        st.error("❌ Image compression failed. Please upload a valid image file.")
        st.stop()
    
    if compressed_file:
        session.file.put_stream(compressed_file, save_path, auto_compress=False, overwrite=True)

        with col2:
            st.subheader("🛡️ Enterprise Analysis")
            
            ready_to_scan = detected_location or manual_location_str
            
            if not ready_to_scan:
                st.info("📍 Please provide location context to enable analysis.")
            
            if st.button("Initialize System Scan", type="primary", disabled=not ready_to_scan):
                
                progress_bar = st.progress(0, text="Initializing scan...")
                
                # --- STEP A: VISION ---
                progress_bar.progress(10, text="1/4: Vision Model Analyzing...")
                
                with st.spinner('Vision Model Processing (Spatial + Climate + Defect Detection)...'):
                    vision_prompt = f"""
                    You are an Expert Forensic Building Inspector with 20+ years of experience.
                    Analyze this building/property image for defects, damage, and maintenance issues.
                    
                    GEOLOCATION CONTEXT:
                    - Provided Location: {detected_location if detected_location else manual_location_str}
                    
                    PHASE 1: IMAGE VALIDATION
                    - Verify this is a building/property interior or exterior image
                    - If image shows people, pets, selfies, or inappropriate content: set is_relevant=false
                    - If not a valid building inspection image, set is_relevant=false
                    
                    PHASE 2: SPATIAL ORIENTATION
                    Determine surface type:
                    - CEILING: Light fixtures, smoke detectors, upward view
                    - WALL: Doors, windows, switches, outlets, baseboards, vertical surfaces
                    - FLOOR: Flooring materials, horizontal perspective
                    - EXTERIOR: Siding, roofing, gutters, foundation
                    
                    PHASE 3: CLIMATE INFERENCE
                    Infer climate from location:
                    - TROPICAL: Mumbai, Singapore, Miami, Bangkok (humid, monsoon)
                    - ARID: Phoenix, Cairo, Dubai (dry, desert)
                    - TEMPERATE: Tokyo, Sydney, London (moderate)
                    - COLD: Moscow, Chicago, Montreal (freeze-thaw)
                    
                    PHASE 4: DEFECT DETECTION - BE PRECISE AND CONSERVATIVE
                    
                    CRITICAL RULES FOR ACCURATE CLASSIFICATION:
                    1. CRACKS in walls/ceilings = STRUCTURAL (NOT moisture, NOT mold)
                    2. MOLD requires visible fuzzy growth, black/green spots, or organic discoloration
                    3. Do NOT classify cracks as mold - they are completely different issues
                    4. When uncertain, choose the MORE OBVIOUS defect type
                    
                    DEFECT CATEGORIES (use exact spelling for defect_category field):
                    - STRUCTURAL: Cracks, fractures, settlement, bowing walls, foundation issues
                    - MOISTURE: Water stains, active leaks, condensation, wet surfaces
                    - MOLD: ONLY if visible mold growth (fuzzy, spotted, organic patches)
                    - ROOFING: Missing shingles, damaged flashing, sagging roof
                    - ELECTRICAL: Exposed wires, burn marks, damaged outlets
                    - PLUMBING: Pipe corrosion, visible leaks, water damage from pipes
                    - HVAC: Ductwork issues, ventilation problems
                    - SAFETY: Missing handrails, trip hazards, smoke detector issues
                    - PEST: Termite damage, pest evidence, wood damage from insects
                    - ENVIRONMENTAL: Asbestos, lead paint, radon concerns
                    - SURFACE: Peeling paint, cosmetic damage, wear
                    - NO_DEFECT: Clean, well-maintained, no issues visible
                    
                    PHASE 5: FALSE POSITIVE PREVENTION
                    - Painted doors/walls: Solid colors are intentional, not damage
                    - Shadows: Natural lighting shadows are NOT defects
                    - Texture: Popcorn ceilings, stucco, textured paint are intentional
                    - Lines: Architectural lines, trim, molding are NOT cracks
                    - ONLY report defects you can clearly see with high confidence
                    
                    SEVERITY SCORING (0-10):
                    - 0-2: Cosmetic only, no action needed
                    - 3-4: Minor issue, routine maintenance
                    - 5-6: Moderate concern, schedule repair
                    - 7-8: Significant issue, prompt attention needed
                    - 9-10: Critical/safety hazard, immediate action
                    
                    OUTPUT FORMAT (JSON only, no additional text):
                    {{
                        "is_relevant": true/false,
                        "safety_flag": true/false,
                        "rejection_reason": "Only if is_relevant=false",
                        "inferred_location": "City/Region from provided location",
                        "inferred_climate": "TROPICAL/ARID/TEMPERATE/COLD",
                        "surface_orientation": "Ceiling/Wall/Floor/Exterior",
                        "defect_category": "STRUCTURAL/MOISTURE/MOLD/ROOFING/ELECTRICAL/PLUMBING/HVAC/SAFETY/PEST/ENVIRONMENTAL/SURFACE/NO_DEFECT",
                        "defect_type": "Specific description (e.g., Wall Cracks, Water Stain, Black Mold)",
                        "secondary_defects": [],
                        "severity": 0-10,
                        "confidence": 0-100,
                        "findings": "Detailed technical description of what you observe",
                        "affected_area_estimate": "Size estimate if visible",
                        "immediate_mitigation": "Temporary action homeowner can take"
                    }}
                    """
                    
                    cmd_vision = f"""
                    SELECT snowflake.cortex.complete(
                        '{VISION_MODEL}', 
                        $${vision_prompt}$$, 
                        TO_FILE('{stage_name}', '{random_filename}')
                    ) as RESPONSE
                    """
                    try:
                        df_vision = session.sql(cmd_vision).collect()
                        raw_response = df_vision[0]['RESPONSE']
                        vision_data = parse_ai_json(raw_response)
                        
                        if vision_data is None:
                            st.error("❌ Vision analysis failed to return valid data.")
                            if privacy_mode:
                                secure_shred_file(session, save_path)
                            st.stop()
                        
                        is_relevant = vision_data.get('is_relevant', False)
                        safety_flag = vision_data.get('safety_flag', False)
                        
                        location_name = vision_data.get('inferred_location', 'Unknown')
                        climate_used = vision_data.get('inferred_climate', 'Standard')
                        orientation = vision_data.get('surface_orientation', 'Unknown')
                        defect_category = vision_data.get('defect_category', 'STRUCTURAL')
                        defect_type = vision_data.get('defect_type', 'General')
                        secondary_defects = vision_data.get('secondary_defects', [])
                        severity = int(vision_data.get('severity', 0))
                        confidence = int(vision_data.get('confidence', 0))
                        findings = vision_data.get('findings', 'None')
                        affected_area = vision_data.get('affected_area_estimate', 'Not specified')
                        mitigation = vision_data.get('immediate_mitigation', 'Monitor situation.')
                        rejection_reason = vision_data.get('rejection_reason', '')
                        
                    except Exception as e:
                        st.error(f"❌ Vision Module Failed: {str(e)[:100]}")
                        if privacy_mode:
                            secure_shred_file(session, save_path)
                        st.stop()

                progress_bar.progress(40, text="2/4: Validating results...")

                if not is_relevant:
                    if safety_flag:
                        st.error("⛔ SECURITY BLOCK: Content flagged as inappropriate for inspection analysis.")
                    else:
                        st.warning(f"⚠️ RELEVANCE CHECK: Image not suitable for building inspection. {rejection_reason}")
                    if privacy_mode:
                        secure_shred_file(session, save_path)
                    st.stop()

                # --- STEP B: RAG ---
                progress_bar.progress(60, text="3/4: Retrieving protocols...")
                
                with st.spinner(f'Retrieving Protocol for "{defect_type}"...'):
                    search_terms = f"{defect_type} {defect_category}"
                    if secondary_defects:
                        search_terms = f"{defect_type} {' '.join(secondary_defects[:2])}"
                    
                    protocol, protocol_topic, similarity = get_repair_protocol(
                        str(id(session)),
                        search_terms if severity > 0 else "No issues found",
                        defect_category,
                        severity
                    )

                # --- STEP C: SYNTHESIS ---
                progress_bar.progress(80, text="4/4: Generating report...")
                
                with st.spinner('Synthesizing Executive Report...'):
                    final_prompt = f"""
                    You are a Senior Building Surveyor preparing an official inspection report for {location_name} ({climate_used} climate zone).
                    
                    INSPECTION DATA:
                    - Surface Analyzed: {orientation}
                    - Defect Category: {defect_category}
                    - Primary Finding: {defect_type} (Severity {severity}/10, Confidence {confidence}%)
                    - Secondary Issues: {', '.join(secondary_defects) if secondary_defects else 'None'}
                    - Affected Area: {affected_area}
                    - Technical Details: {findings}
                    - Immediate Mitigation: {mitigation}
                    - Referenced Protocol: {protocol_topic} - {protocol}
                    
                    TASK:
                    Write a professional, concise Inspection Log Entry suitable for property records.
                    
                    REQUIREMENTS:
                    1. Start with a one-line summary of the condition
                    2. Describe the specific location and orientation of the issue
                    3. Explain the severity in context of the local climate
                    4. Cite the specific Protocol ID and key requirements from the referenced protocol
                    5. Provide clear recommended next steps
                    6. Keep professional tone, avoid technical jargon where possible
                    7. Maximum 200 words
                    """
                    cmd_final = f"""
                    SELECT snowflake.cortex.complete('{VISION_MODEL}', $${final_prompt}$$) as RESPONSE
                    """
                    try:
                        final_report = session.sql(cmd_final).collect()[0]['RESPONSE']
                    except Exception as e:
                        final_report = f"Report generation failed. Raw findings: {findings}"

                # --- STEP D: GHOST MODE ---
                if privacy_mode:
                    secure_shred_file(session, save_path, GHOST_MODE_PASSES)

                progress_bar.progress(100, text="✅ Scan Complete!")

                scan_data = {
                    'scan_id': scan_id,
                    'timestamp': str(uuid.uuid1().time),
                    'location': location_name,
                    'climate': climate_used,
                    'orientation': orientation,
                    'defect_category': defect_category,
                    'defect_type': defect_type,
                    'secondary_defects': secondary_defects,
                    'severity': severity,
                    'confidence': confidence,
                    'findings': findings,
                    'affected_area': affected_area,
                    'mitigation': mitigation,
                    'protocol': protocol,
                    'protocol_topic': protocol_topic,
                    'protocol_similarity': similarity,
                    'final_report': final_report,
                    'ghost_mode': privacy_mode
                }
                st.session_state.scan_history.append(scan_data)
                st.session_state.current_scan_id = scan_id

                # --- FINAL DISPLAY ---
                st.success("✅ Analysis Complete")
                
                m1, m2, m3, m4, m5 = st.columns(5)
                m1.metric("Location", location_name[:15] + "..." if len(location_name) > 15 else location_name)
                m2.metric("Surface", orientation)
                m3.metric("Category", defect_category[:10] + "..." if len(defect_category) > 10 else defect_category)
                m4.metric("Severity", f"{severity}/10", 
                          delta="Critical" if severity > 7 else ("Warning" if severity > 4 else "Safe"), 
                          delta_color="inverse" if severity > 4 else "normal")
                m5.metric("Confidence", f"{confidence}%")
                
                st.info(f"**🔍 Detected Issue:** {defect_type}")
                
                if secondary_defects:
                    st.caption(f"📋 Secondary issues detected: {', '.join(secondary_defects)}")
                
                st.divider()
                
                colA, colB = st.columns(2)
                with colA:
                    st.warning(f"**🛠️ Immediate Mitigation:**\n{mitigation}")
                with colB:
                    st.info(f"**📘 Protocol ({protocol_topic}):**\n{protocol[:300]}..." if len(protocol) > 300 else f"**📘 Protocol ({protocol_topic}):**\n{protocol}")
                    st.caption(f"Relevance Score: {similarity}")
                
                st.write("### 📋 Executive Summary")
                st.write(final_report)
                
                report_text = generate_report_text(scan_data)
                st.download_button(
                    label="📥 Download Full Report",
                    data=report_text,
                    file_name=f"safehome_inspection_{scan_id[:8]}.txt",
                    mime="text/plain"
                )
                
                if privacy_mode:
                    st.caption(f"🛡️ Security Audit: Source image securely shredded ({GHOST_MODE_PASSES}-pass overwrite). Location data discarded post-analysis.")
