program PExeShield;

uses
  Forms,
  Main in 'Main.pas' {Form1},
  MiscsFuncs in 'MiscsFuncs.pas',
  PackStuff in 'PackStuff.pas',
  Loader in 'Loader.pas',
  RC4 in 'RC4.pas';

{$R *.res}

begin
  Application.Initialize;
  Application.Title := 'ExeShield';
  Application.CreateForm(TForm1, Form1);
  Application.Run;
end.
