# شجرة 4.19.259 الاستوك — ROOT252 / Apollo

## الهدف

شجرة نواة Xiaomi Mi 10T (`apollo`) بنسخة `4.19.259-IMMENSITY-X`، مبنية على شجرة Immensity-X عند الأساس `09f811270e07d2e25cbbbb777143c3d828d4e012`، مع إعداد ROOT252 ومصدر SukiSU Nova المثبّت عند commit `5a3ec4145059ed2c4f22c70a16a28a616e104c33`.

تغييرات ROOT252 ودمج SukiSU Nova وملفات الإعداد والدليل مسجلة في commit المحلي `096e5750887f3495e9253ba4923536a9367a6345` (`ROOT252: integrate SukiSU Nova v3.0.0`). هذا commit موجود داخل سجل Git المرفق في الأرشيف، ولم يُدفع إلى مستودع المصدر الأصلي.

المجلد `out/` وملف `out/.config` محفوظان داخل الأرشيف لدعم البناء التزايدي. `out/` مستثنى من Git tracking حتى لا تُكرر ملفات البناء الكبيرة داخل commit، لكنه موجود كاملًا في الأرشيف. لا تشغّل `make clean` أو `make mrproper` إذا كنت تريد الاستفادة من ملفاته الوسيطة.

## إعدادات ROOT252

المفعّل في الإعداد النهائي: `CONFIG_KSU=y`, `CONFIG_KSU_FEATURE_ADBROOT=y`, `CONFIG_KSU_HACK_ARM64_BRANCH_LINK=y`, `CONFIG_KSU_LSM_SECURITY_HOOKS=y`, `CONFIG_KSU_HEURISTIC_IN_TREE_BUILD=y`، مع `CONFIG_KALLSYMS=y`, `CONFIG_KALLSYMS_ALL=y`, `CONFIG_MODULES=y`, `CONFIG_MODVERSIONS=y`, `CONFIG_MODULE_UNLOAD=y`, `CONFIG_OVERLAY_FS=y`, `CONFIG_COMPAT=y`, `CONFIG_SECCOMP=y`, `CONFIG_SECCOMP_FILTER=y`, `CONFIG_SECURITY=y`, `CONFIG_SECURITY_SELINUX=y`, `CONFIG_AUDIT=y`, `CONFIG_DEBUG_KERNEL=y`, `CONFIG_IKCONFIG=y`, و`CONFIG_IKCONFIG_PROC=y`.

المعطّل حسب المرجع: `CONFIG_KSU_TAMPER_SYSCALL_TABLE=n`, `CONFIG_KSU_SUSFS=n`, `CONFIG_KPM=n`, `CONFIG_KSU_DEBUG=n`, `CONFIG_KSU_DISABLE_32BIT_HOOKS=n`, `CONFIG_KSU_ENABLE_FULL_UID_CHECKS=n`, `CONFIG_KSU_HOSTSREDIRECT=n`, `CONFIG_KSU_NOPRINTK=n`, `CONFIG_KSU_SHELL_HAS_SU_ALWAYS=n`, `CONFIG_KSU_THRONE_TRACKER_ALWAYS_THREADED=n`, و`CONFIG_KPROBES=n`.

إصدار البناء: `KSU_VERSION=30007` و`KSU_VERSION_FULL=v3.0.0-sukisu-nova`. اسم حزمة المدير `com.sukisu.nova`، وقيم التحقق من الحزمة مضمنة في ملفات المصدر.

## البناء التزايدي

من جذر الشجرة، مع بقاء `out/` في مكانه:

```bash
make -j6 O=out ARCH=arm64 \
  CC=clang-14 HOSTCC=clang-14 HOSTCXX=clang++-14 \
  LD=ld.lld-14 LLVM=-14 \
  KSU_VERSION=30007 \
  KSU_VERSION_FULL=v3.0.0-sukisu-nova \
  Image
```

إذا تغيّرت خيارات `.config`، شغّل `olddefconfig` على `O=out` ثم راجع كل القيم قبل البناء. لا تمسح `out/`. ملف الإعداد المستخدم موجود في `out/.config`، والfragment المرجعي في `root-options.fragment`.

## ناتج البناء المسجّل

- `out/arch/arm64/boot/Image`
- إصدار النواة: `4.19.259-IMMENSITY-X`
- SHA-256 للصورة: `20fe7d0da6e4da86bf30d30682204f9f0b9662a9975933ab4d434f7d83d426f9`
- حزمة MIUI AnyKernel3 الكاملة: `IMMENSITY-X-APOLLO-SukiSU-Nova-v3.0.0-4.19.259-ROOT252.zip` في الأصول المرافقة للإصدار.
- الحزمة الكاملة مبنية على قالب Apollo السابق؛ استُبدلت صورة `kernels/miui/Image`، وبقيت ملفات `dtb` و`dtbo.img` وبقية الملفات كما في القالب. سكربت القالب يفلش `dtbo.img` للروم الذي يختاره.

## حالة التجربة وحدودها

أفاد المستخدم بأنه فلش حزمة التفليش الحالية على جهازه وأنها اشتغلت. كما أكد سابقًا أن الجهاز أقلع وعمل الروت على مرجع ROOT252.

لم تُضف إصلاحات بطارية جديدة في هذا العمل، وحُفظت تعديلات البطارية الموجودة في الشجرة. فحص `git diff --check` مرّ، وأزيلت نداءات تكامل KSU اليدوية القديمة من الملفات الخمسة التي راجعناها.
