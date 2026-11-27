สิ่งที่ทำเสร็จไปแล้ว (Completed)
Phase 1: Data Cleaning & Anonymization (เตรียมข้อมูลและปกปิดความลับ)

คลีนข้อมูล Firewall Log ดิบ (ตัดข้อความส่วนเกินให้เหลือตัวเลขล้วน เช่น timestamp, src_port, dst_port)

ทำ IP Anonymization แปลง IP จริงเป็นรหัสตัวแทน (Zone_xxxx.Host_xxxxxx) โดยยังรักษาโครงสร้าง Subnet/VLAN เดิมไว้ เพื่อให้เอาไปเทรน AI และโชว์บน Dashboard ได้อย่างปลอดภัย 100%

สร้างฟีเจอร์พื้นฐาน is_cross_zone (เช็กการเชื่อมต่อข้ามวง) และได้ไฟล์พร้อมใช้งานชื่อ clean_anonymized_log.csv

Phase 2: Graph Construction (สร้างโครงข่ายกราฟ)

เขียนสคริปต์ Python (NetworkX) แปลงตาราง Log ให้เป็น Directed Graph พร้อมคำนวณค่าพื้นฐานอย่าง PageRank และจำนวน Port/IP ที่ติดต่อ

Phase 5 (Prototype): หน้าจอ Web Dashboard (16:9 Interactive UI)

ออกแบบและสร้างหน้าเว็บต้นแบบ NETGUARD แนวนอน 16:9 ที่มีแผนที่โลก Network Topology, ตัวเลือกสลับ Graph View และปุ่มจำลองเส้นทางสีแดง (Blast Radius Simulator) เรียบร้อยแล้ว

2. สิ่งที่เหลืออยู่และต้องทำต่อ (Remaining Tasks & Next Steps)
เพื่อนที่รับช่วงต่อสามารถลุยต่อตาม 3 ขั้นตอนหลัก นี้ได้เลยครับ:

อัปเกรดและเทรนโมเดล AI (Phase 3: Model Training & Tuning)

สกัดฟีเจอร์พฤติกรรมเพิ่ม: เพิ่มการนับความถี่ตามช่วงเวลา (Time-window) เพื่อจับพฤติกรรม Ping Sweep (ยิง ICMP หลายเครื่อง), Port Scan และ Beaconing

เทรนโมเดล & วัดผล: นำ clean_anonymized_log.csv มาเทรนโมเดล (เช่น Isolation Forest, XGBoost หรือ Graph Autoencoder) พร้อมจำลองข้อมูลโจมตี (Synthetic Attack Injection) เพื่อวัดค่า F1-Score / Precision / Recall เก็บไว้ใส่สไลด์พรีเซนต์

อัปเกรดระบบจำลองความเสียหาย (Phase 4: Blast Radius Engine)

ปรับสูตรคำนวณการลุกลาม (BFS / Graph Traversal) ให้ถ่วงน้ำหนักตามความเสี่ยงของ Port (เช่น RDP:3389, SMB:445, SSH:22, ICMP) และส่งออกผลลัพธ์ (Nodes, Edges, Anomaly Scores, Alerts) เป็นไฟล์ network_graph_data.json

เชื่อมข้อมูลจริงเข้าหน้าเว็บ & เตรียมพรีเซนต์ (Integration & Final Demo)

นำไฟล์ผลลัพธ์จากโมเดล AI (clean_anonymized_log.csv หรือ .json) อัปโหลดเข้าหน้า Web Dashboard แทนข้อมูลตัวอย่าง (Sample Data)

ตรวจสอบความถูกต้องของเส้นทางสีแดงบนหน้าเว็บ และจัดทำสไลด์สรุปสถาปัตยกรรม + ผลวัดประสิทธิภาพโมเดลสำหรับวันนำเสนอ