unit IATStuff;

interface

uses Windows, SysUtils, PeLib, Classes, Dialogs;

type
    PTIATSection = ^TIATSection;
    TIATSection = packed record
    IAT : PChar;
    Size : Dword;
end;

implementation

end.
