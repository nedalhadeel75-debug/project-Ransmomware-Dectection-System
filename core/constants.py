from enum import Enum
class RiskLevel(Enum):
   SAFE       = "SAFE"        # آمن - لا يوجد نشاط مريب
   SUSPICIOUS = "SUSPICIOUS"  # مريب - شيء غريب لكن ليس هجومًا مؤكدًا
   ATTACK     = "ATTACK-LIKE" # هجوم - سلوك شبيه بالهجوم!
class EventType(Enum):
    CREATED  = "CREATED"   # حدث: تم إنشاء ملف جديد
    MODIFIED = "MODIFIED"  # حدث: تم تعديل ملف موجود
    DELETED  = "DELETED"   # حدث: تم حذف ملف
    RENAMED  = "RENAMED"   # حدث: تم إعادة تسمية ملف