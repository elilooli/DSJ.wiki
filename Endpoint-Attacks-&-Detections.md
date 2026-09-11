# WMI Subscription Event


## The Attack Simulation 

for this simulation I will be using Managed Object Format (MOF) and mofcomp.exe to compile it but there are so many other ways to do this as well.

MOF file content:

>#pragma namespace ("\\\\.\\root\\subscription")
instance of __EventFilter as $Filter
{
    Name = "Process Start Test Filter";
    EventNamespace = "root\\cimv2";
    Query = "SELECT * FROM __InstanceCreationEvent WITHIN 2 WHERE TargetInstance ISA \"Win32_Process\"";
    QueryLanguage = "WQL";
};
instance of CommandLineEventConsumer as $Consumer
{
    Name = "Process Start Test Consumer";
    CommandLineTemplate = "C:\\Windows\\System32\\cmd.exe /c echo testing the mof file>> C:\\Windows\\Temp\\ test.txt";
};
instance of __FilterToConsumerBinding
{
    Filter = $Filter;
    Consumer = $Consumer;
};

in this file you can put any conditions you want under __EventFilter and any command you want to run under CommandLineEventConsumer, but you do not have to use these conditions or even classes for this test I just went with this logic "when any windows process runs create the test.txt file in C\Windows\Temp dir containing testing the mof file".

_for this attack you need Admin privileges. _

then I started cmd as admin and compiled the file using mofcomp.exe

<img width="1460" alt="1" src="https://github.com/user-attachments/assets/27f43df3-b55a-4697-b871-830d8f9b511d" />

then after running a windows process like notepad.exe the command is executed and creates the file.

<img width="299" alt="image" src="https://github.com/user-attachments/assets/ba82b2e9-e3ce-4071-9b62-6f72708286d2" />

<img width="1363" alt="image" src="https://github.com/user-attachments/assets/fde4b2a6-2471-4889-9373-df92dc971f05" />


***
## DSJ Detections
some custom findings the actual searches are in the app local/savedsearches.conf

1. Suspicious WMI Event Content

<img width="1895" alt="image" src="https://github.com/user-attachments/assets/6217a513-a19d-4e53-a155-b4e88ef02992" />

usage of shells/suspicious classes/objects in the wmi event

2. spicious WMI Namespace

<img width="1906" alt="image" src="https://github.com/user-attachments/assets/a4dfbc89-16f0-40e5-8bc0-d74a63501e19" />

root\subscription is mostly used for permanent WMI event subscriptions, root\cimv2 used in most tutorials\tests

3. Suspicious MOF Compilation via mofcomp.exe

<img width="1897" alt="image" src="https://github.com/user-attachments/assets/4bb588df-2db6-4ee8-8e11-645b7d22f875" />

granted this is like Windows MOF Event Triggered Execution via WMI but this covers much more and still no noise

4. Unusual Process with MOF File Activity

my file system logging and datamodels are not in perfect conditions right now but this is the log that would be matched

<img width="1598" alt="image" src="https://github.com/user-attachments/assets/250c57cc-fe37-4440-a2e0-3841c8b3919a" />

5. *bonus WMI SCM Consumer Masquerading

`index=windows 'wmi' EventCode=5861 
| xmlkv 
| fillnull value="-" 
| stats min(_time) as firstTime max(_time) as lastTime count by host CONSUMER Namespace ESS PossibleCause 
| search (CONSUMER = "NTEventLogEventConsumer=\"SCM Event Log Consumer\"" OR ESS = "SCM Event Log Filter" OR PossibleCause = "*Name = \"SCM Event Log Consumer\"*") NOT (PossibleCause = "*instance of NTEventLogEventConsumer*" , PossibleCause = "*instance of NTEventLogEventConsumer*") `

***

## Splunk Detections
these are some of the ESCU 6.1.0 findings that was related to this attack specifically.

1. [ESCU - Detect WMI Event Subscription Persistence - Rule](https://research.splunk.com/endpoint/01d9a0c2-cece-11eb-ab46-acde48001122/)

<img width="1903" alt="2" src="https://github.com/user-attachments/assets/76af3ed9-a703-43c6-aedd-b6b42a364db6" />

caught the attack using Sysmon EventCode 20 (a wmi event consumer is registered), no noise

2. [ESCU - WMI Permanent Event Subscription - Sysmon - Rule](https://research.splunk.com/endpoint/ad05aae6-3b2a-4f73-af97-57bd26cee3b9/)

<img width="1897" alt="image" src="https://github.com/user-attachments/assets/a8a65730-6bb5-44f7-91b5-4b21e738e6e6" />

caught the attack using Sysmon EventCode 21 (The consumer is associated/bound to the filter), no noise

3. [ ESCU - Windows MOF Event Triggered Execution via WMI – Rule ](https://research.splunk.com/endpoint/e59b5a73-32bf-4467-a585-452c36ae10c1/)

<img width="1897" alt="image" src="https://github.com/user-attachments/assets/3b0aa257-ed8b-48d7-8c58-0e639f5c090d" />

caught the attack using Process creation "mofcomp.exe spawned by cmd.exe or powershell.exe or process of mofcomp compiling from suspicious user writable locations.", no noise

4. [ESCU - Process Execution via WMI - Rule](https://research.splunk.com/endpoint/24869767-8579-485d-9a4f-d9ddfd8f0cac/)

<img width="1902" alt="image" src="https://github.com/user-attachments/assets/b5aacc16-0b94-4a2d-bae7-c7d1c15b0d6a" />

caught the attack using Process creation "execution of a process by WmiPrvSE.exe", low noise but as you can see it creates a log each time the event happens so if you don't have throttling on it might fill up your mission control.

_now these ones use a regex that does not match with XML data it matches with plain text (input.conf => renderxml=0), also they were very noisy when they matched and the Splunk site itself is not happy about it which you can see in the detection setting part, so keep that in mind._

5. [ESCU - WMI Permanent Event Subscription - Rule](https://research.splunk.com/endpoint/71bfdb13-f200-4c6c-b2c9-a2e07adf437d/)

 bassically matches with every wmi event of 5861 with the word binding in it which is a given, can be affective in lab environment not in the real world.

6. [ESCU - WMI Temporary Event Subscription - Rule](https://research.splunk.com/endpoint/38cbd42c-1098-41bb-99cf-9d6d2b296d83/)

bassically matches with every wmi event of 5860 with the word Temporary in it which is a given, can be affective in lab environment not in the real world.



# COM abuse
this will be three section each section with different attacks and detections (1.Persistence — COM Hijacking T1546.015, 2.Execution — LOLBin T1218.010, 3.DCOM abuse). some may have overlapping detections.
but they most need the same log sources to detect registry changes and process creation logs(either from windows or sysmon preferably in datamodel Registry and Process
)

## COM scriptlet The Attack Simulation 
for this simulation I used sciptlet file to create a COM component.you can execute anything you want in it I just used it to create a file with a timestamp in it.
 
<img alt="image" src="https://github.com/user-attachments/assets/f6297c9d-bde5-4327-9ec4-55d2bab9cf56" />

then we register InprocServer32 (in HKCU\Software\Classes\CLSID\) a GUID pointing to scrobj.dll

<img alt="image" src="https://github.com/user-attachments/assets/e7232eeb-50d1-463e-8d8f-eb99057ad51d" />

then we register ScriptletURL as a subkey with a full path to our scriptlet file (it's worth noting that if the .sct file is deleted or moved this COM will become orphaned and will no longer work)

<img alt="image" src="https://github.com/user-attachments/assets/4833030b-f515-480f-94c0-24f624a6c864" />

then you need to trigger it in a real world example it would be something more sophisticated like a scheduled task but I did it manually.

<img alt="image" src="https://github.com/user-attachments/assets/b986b0fa-b709-42a0-a06e-d06e0973b398" />
<img alt="image" src="https://github.com/user-attachments/assets/cd762226-a031-4aaa-ab46-c0ac77d03d4a" />


 ***

## Splunk Detections
these are some of the ESCU 6.6.0 findings that was related to this attack specifically(I did not use the ones that have been removed).

1. [ESCU - Detect Regsvr32 Application Control Bypass - Rule](https://research.splunk.com/endpoint/070e9b80-6252-11eb-ae93-0242ac130002/)

<img alt="image" src="https://github.com/user-attachments/assets/986ab617-c62b-4bfa-9c93-3916bea53f04" />

2. [ESCU - Windows COM Hijacking InprocServer32 Modification - Rule](https://research.splunk.com/endpoint/b7bd83c0-92b5-4fc7-b286-23eccfa2c561/)

<img alt="image" src="https://github.com/user-attachments/assets/2e88933a-e809-4823-b79b-d48c03d8e89a" />

3.[ESCU - Windows New InProcServer32 Added - Rule](https://research.splunk.com/endpoint/0fa86e31-0f73-4ec7-9ca3-dc88e117f1db/)

<img alt="image" src="https://github.com/user-attachments/assets/b7f945a8-d87f-4c24-be1d-479ca362f5bd" />

**!! this rule did not match on it's own because it looked for "\InProcServer32\\" while the registry that we added the subkey ended with "\InProcServer32"**

bonus. [ESCU - Regsvr32 Silent and Install Param Dll Loading - Rule](https://research.splunk.com/endpoint/f421c250-24e7-11ec-bc43-acde48001122/)

<img alt="image" src="https://github.com/user-attachments/assets/b371ee24-4e11-4cee-b4cc-c76b1d29d099" />

this command was not part of the necessary operation it was kind of a sanity check but still it did catch it. 

***

## DSJ Detections

also to evade the ESCU rules I did one version where I used a .reg file instead of the command lines.

<img alt="image" src="https://github.com/user-attachments/assets/a8702801-9278-4c38-8560-28f34b0093b0" />

<img alt="image" src="https://github.com/user-attachments/assets/5dfc1c03-b57d-46a8-a689-2c92994e0628" />

<img alt="image" src="https://github.com/user-attachments/assets/fe7abbc9-9f05-4908-acf8-ba563c454589" />

the scriptlet was the same and I just r-clicked it and merged it, no commandlines involved that used inprocserver32 or scrobj.