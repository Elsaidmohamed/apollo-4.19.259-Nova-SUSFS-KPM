# تقرير إصلاح فجوة SELinux — بناء تزايدي جديد (2026-12-28)

## ما كان ناقصًا وما أُكمل

التدقيق السابق (`SELINUX-AUDIT-2026-12-28.md`) أثبت فجوة واحدة حقيقية: عمليتا `/sys/fs/selinux/context` و`/sys/fs/selinux/access` كانتا تردّان بإجابات حقيقية لأي عملية تطبيقية (UID ≥ 10000)، بينما صفحة status المقروءة من العملية نفسها مزيّفة. السبب مزدوج: رقعة SUSFS الأصلية لا تعرّف دوال `my_write_context`/`my_write_access` بل تفترض أن KernelSU يصدّرها (نموذج الاستلام)، وهذه الشجرة لا تصدّرها فأُزيلت مراجعها عند الربط؛ وبديل SukiSU الجاهز لهاتين العقدتين (خطف fops لدالة `selinux_transaction_write`) كان معطّلًا عمدًا في وضع SUSFS لأن كود التهيئة افترض أن «النواة تخدم context/access بنفسها».

الإكمال تم بالخيار الأصغر والأكثر اتساقًا مع تصميم الشجرة: **تفعيل خطف المعاملات الخاص بـSukiSU في بناء SUSFS أيضًا**. التعديل الوحيد في ملف واحد (`drivers/kernelsu/feature/selinux_hide.c`، خيط التهيئة `ksu_selinux_hide_init_thread`): أُضيف استدعاء `ksu_init_hook_transaction_ops_write()` داخل فرع `CONFIG_KSU_SUSFS` بعد بناء fake-status، مع تعليق يوثّق سبب عدم الاكتفاء بافتراض الرقعة. صفحة status ما زالت تُخدم بالمسار النووي الخاص بـSUSFS، والآن context/access تُخدمان بخطف المعاملات: السياقات المتعقَّبة (نوعا KSU وقواعد السياسة اللاحقة) تُفسد قبل وصولها للدالة الأصلية، وردّ access يُعاد ضبط رقم تسلسله. الإصلاح محكوم بنفس شروط SukiSU القائمة (الميزة مفعّلة، الخيط تحت Seccomp، UID ≥ 10000، مطابقة القوائم المتعقَّبة) — وهو أضيق من نموذج `my_*` الكامل لكنه يغلق الفجوة بالمنطق نفسه الذي يعمل في مسارَي setprocattr/setxattr النشطين أصلًا.

ما لم يُكمل عمدًا في هذه الجولة: تعريفات `my_*` الكاملة وتتبّع `susfs_add_sus_type`/`susfs_add_sus_avd_allowed_by_type`، لأن نقلها من فرع KernelSU متوافق مع نموذج الاستلام يصطدم بنموذج SukiSU الحالي القائم على `ksu_patch_text` ويحتاج تدقيق تعارضات أوسع. أثر غيابها ثانوي ما دام خطف المعاملات وقوائم SukiSU قائمين.

## البناء

نُفّذ بناء تزايدي بنفس البيئة والأمر الموثقين في `REPORT.md` تمامًا (Clang/LLVM/LLD 14.0.6، ‏`KSU_VERSION=30007`، ‏`KSU_VERSION_FULL=v3.0.0-sukisu-nova`، ‏`-j6`، دون أي تنظيف ودون مساس بـ`out/.config`). انتهى البناء بنجاح (رمز الخروج 0) وأعاد تجميع ملفًا واحدًا متأثرًا فقط (`drivers/kernelsu/ksu.o`) ثم الربط الكامل. ظهرت في السجل الرسائل المثبتة الأربع: إصدار SukiSU-Nova، و`using SUSFS_INLINE_HOOK`، و`KPM is enabled`، و`SUSFS_VERSION: v2.3.0`، ثم ‏`LD vmlinux` و`OBJCOPY arch/arm64/boot/Image`.

التحقق من المخرجات المبنية نفسها: الرمز `ksu_selinux_transaction_write` موجود في `System.map` بجانب `selinux_transaction_write` الأصلية و`initialize_fake_status`، وسلاسل التسجيل (`transaction_ops->write hijack ret` وفساد السياق) موجودة نصيًا داخل الصورة. هاش الصورة الجديدة قبل الباتش ‏`d78038ddd07a4760596a6039b97d069687ecb0c2efd36b87507508a163d94ec8`، وهاش `vmlinux` ‏`341bede80cd61d24123c6a847c23f941b7e72282c6a2b42c9816a96245d04367`.

## الباتش والتغليف

عُمل باتش KernelPatch للصورة الجديدة بالأمر الرسمي ‏`kptools -p -k kpimg -s <superkey> -i Image -o Image.patched` بنفس المفتاح الفائق الموثق في `REPORT.md` و`superkey.txt` (طوله 48 حرفًا)، فوجد كل الرموز المطلوبة (منها `avc_denied` و`slow_avc_audit` و`paging_init`) وانتهى بـ`patch done`، وتحقق ‏`kptools -l` أظهر ‏`patched=true` وإصدار kpimg ‏`0xe00`. وُضعت الصورة المخترقة في قالب AnyKernel3 مكان `kernels/miui/Image` فقط، وأُعيد التغليف في حزمة جديدة باسم مميز، والحزمة السابقة التي عملت على الجهاز لم تُمسّ.

- الحزمة الجديدة: `IMMENSITY-X-APOLLO-SukiSU-Nova-v3.0.0-4.19.259-ROOT252-SUSFS-v2.3.0-KPM-Patched-SELinuxFix.zip`
- هاش SHA-256 للحزمة: `e81329835dddc2033bd7c0968c0cbb533a73686d0637a989bee6a6ee52176f5f`
- هاش SHA-256 للصورة المخترقة داخلها: `2e518f6a5593b3b24665251c48c8b4313e49cd1747464dabbf3c2c7e0840f6c8`
- كوميت الإصلاح في الشجرة على الفرع ‏`susfs-kpm/v2.3.0-apollo`: ‏`8759bc41a0e7`

التفليش على روم مبني على MIUI كما في الحزمة السابقة (حمولتا AOSP وAOSPA ما زالتا صورتين سابقتين غير مدمجتين). الاختبار الحاسم على الجهاز يُجرى من عملية تطبيقية UID ≥ 10000 تحت Seccomp (لا من شل روت): الاستعلام عن سياق حساس عبر عقدة context وعن قرار وصول عبر عقدة access يجب أن يظهرا الآن معالَجَين باتساق مع صفحة status المزيّفة، مع بقاء Enforcing وSUSFS وKPM كما هي.

تنبيه قائم لم يتغير: المفتاح الفائق منشور في المستودع العام كما وُثّق سابقًا؛ غيّره بأمر `kptools -r` إن أردت خصوصية كاملة.
