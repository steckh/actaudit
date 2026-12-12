# ruff: noqa: E501  (one row of pixels per line)
"""The banner eye as pixel art: a neon, glitching eye with a slit pupil, cyan on the left to pink on the right.

Generated from the actaudit banner image by sampling it into 144x44 square pixels and quantising the
colours to a palette of 62. Each character of ROWS is an index into PALETTE (0-9, a-z, A-Z); a space
is a transparent pixel. Regenerate with the script kept next to the source image rather than editing by hand.
"""

PALETTE = (
    "7b78fe", "527cfd", "389afe", "3c7ef9", "2eaaff", "2e9dfb",
    "2e8df9", "2e7eed", "25b4ff", "27b0ff", "29adff", "27a2fc",
    "2696fc", "268af0", "267ae5", "22b5ff", "18b7f9", "19acf8",
    "18a3f8", "209afa", "2095fb", "129df6", "1497f4", "1f8dff",
    "1f89d7", "158df6", "148acc", "1b82f2", "1779e5", "157fba",
    "1576b9", "f86efe", "e76eff", "ff62ed", "f263f6", "d96fff",
    "c86eff", "d364fb", "c163f7", "ff56df", "ff54b9", "f253d6",
    "d153cc", "f14ab6", "d345a8", "bf44b0", "bd3e85", "a66dfa",
    "7767fd", "6970ff", "6965f8", "9b59e3", "6d59e5", "ae3c8d",
    "8b46b7", "526dfa", "386ce8", "266cd6", "166ebf", "3d5fce",
    "464cbd", "1e59bc",
)

ROWS = (
    "                                                                  U     Y1T         QM                                                          ",
    "                                                         ZUU                  QQ      LL                                                        ",
    "                                                       VV3XZVZU    YX    YY   YYQQY   SSACC  S      SG                                          ",
    "                                                       33X  ZZr    TTXYYQOMMMO  MMQ     PCPSSC       S                                          ",
    "                                                    n7333Z  V7rTTTT1TTTTOOMMMM MMMMSS      CCABB                                                ",
    "                                Z            V    ZZ33V  ZU333UTTTUTTY  QOMMMM  MMMLLLMPCS   CBBP     wv                                        ",
    "           Z ZZZZZZZZZZZZZ                   V   rr373333U33U33                    MMMPPCCACPCBBBBB     Gy                                      ",
    "         eZe77eeee3eeee77ee            u      ZZZ666663UUZVVXXX                       SSPPCCCBBBBBwJJJ  JG                                      ",
    "                                     nnZ      r6n666666                                    CCBBPBBByyv                                          ",
    "                           jknnnspnnnnn       666666n7V                                      CBBBBwyyv                                          ",
    "                                          7rnn666ZZ                                             CBBvyvxxxx   GxJ                                ",
    "                        uuuuWWW  W      ZZrnnreZZ                                                  GBFxxxx   JyFJJ     RJJR                     ",
    "       2               tu        W     eZVrn62                                                        xxxxJ  JFDDD      HFIJJ                   ",
    "                                     nncnnZ                                                             DDDDD                                   ",
    "       oqqq  ttttt  tqqqqtquqiao   ssnnnnd                        Z        ZZY  Y                       RJDDDII      FFH  RIHFFHIR I            ",
    "       illq  hhggggggmmligglmmmu  Wnnnnnsu                       WV  UU    U33  X                         IHHFFI     IHI  RIIHIRIR I            ",
    "                         ht     objkk Z             6Z         Z V   33     33Z   Y                          EFFEE      FFIRRRRRRRKKRRRRR       ",
    "  tqqqqoqqooutq  ott iuo ut    ubjjnp               n       7  Vr3   33     33    Y                            HEEEER   RKK  RKKKKKKKKKKK RKK   ",
    "              t              drcjju              VdW         ZV    62X        U1U ZZZ  Y                        EEEEER                          ",
    "                     lo     Zjkkoo            Wo nrs      ZZ  6    66         313 3ZY  Y                        JJEEEHIK      I                 ",
    "             hllhfqtuhh  thnskjo              kc rps          r Vrr66         1333T  YTT             S            HEEEEE     IEEE               ",
    "         ltuuttqtt       hbi4           id  jj ckbbb        7c 6666            XT1TTTNO YQY     BBBCCC               HEEEEK                     ",
    "    t      tt          uiiou            ip  mj kkbbb        e6 6e22             UTTTXOY O       BBBCCC                 KEEK        K            ",
    "                     WWuqt             tb9 t88ba4444     eeeons5d22             111NQX YQ       zzzwwwGG y              KKIII            RII    ",
    "                     Ws            tm  qiir88f9aaaaa   rVnnkZWpc5nn             111TNY M  M     zzzwwwyyGyS               KEEEEI H              ",
    "           tt                      li  qllk8f8999aaa     rnrdcnccnn             111NNQNNOOO     zzzwwwvvvyJ                  HEEEEHI            ",
    "           uu                     tiltuihf8899999a4a   Z nkoccnccnn             111NNNNNOOY     zzzwwwvvvxGJJ                KKIHHEE            ",
    "                                liihl8j8ffffff899aaa     ojkcnrc6c5             11NOTONOYQ MM   zzzwwwvvvxxDx GG                  EEK           ",
    "                                suailfgfff8ff889aaaa     ojkcnc6cb5             NNNNNNOMM 0MQ   zzzwwwvvxxxDxxxG                        KKKK    ",
    "                  ttt       o     iilggfff8888899aaaZ    okcenccc55WW          ZNNNNN000QY0   SSzzzwwwvvxxxDDxxJ                        IIIIK   ",
    "                ttggf    m  t     milggfff888889aaaarW  ZVnpknpcn66nn         V7NNNNNMMQMMM   CBzzzwwwvvxxxDDxy              RRRR               ",
    "                oiggglho     iio     ggfff888889aaa4rV   Vnkknkkkn6nn         U11NNNNNMOMMM   AAzzzwwwvvxxxDDD             IIEEEHI              ",
    "                  hhgggh      qu     fffff8f88899aaa44   Wnncnckccc24         111NNNNNOMMQQ   AAzzzwwwvvvxxFFJ            IDDHHR                ",
    "                     l  llu          llhjiffff899aaaaao  Zrpkknjncc44         111NNNNNNO     PAAzzzwwwvvvvG               IEF                   ",
    "                        hlfff          qiu8fff899aaaaab  Zsrjknk5bb44bo     X3111NNNNNNN     AAAzzzwwwvvGGJ           FF                        ",
    "                        quqofWu        ut 8fff989aaaaaaou   jnnc5bb4455o   V66111NNNNNNN   PLAAAzzzwwwGG           JJHDD                        ",
    "                            hllm          di88999aaaa4a4d   sspkcbbcc555W  62211111OTTXY   LLAAAzzzwww            GxDHJR                        ",
    "                        iiu  llfgg            f89aaaa4444o     jjbbjc555o Z222111TTOTY    MLLAAAzzBzBP         Gxxxyx    JDDF                   ",
    "                               tttjmo         t9a9aa44444b5    ckcbcc55cce6222311T1     PLLLLAAAAAAS         SGS                                ",
    "                                  qqqqqu         5o54444444o     ocnn66c6n322233UXX    YLLLLLLCCS          JSyyJ                                ",
    "                                  um llllt          4aa44444u    Wpnnccc6r666233      OOLLLLLS            FyyyyS                                ",
    "                                       qlpk            dk444444                    TT0000M0           PCPC                                      ",
    "                                        quWdiju           Wud5555                  TTQYY           QPP                                          ",
    "                                           Wplbbb uu           sppn                             QMQ                                             ",
)
