// Английский синтаксис, метки, попытка, тернарник, вложенные вызовы, Выполнить
Var КэшМодуля Export;
Var СчётчикВызовов;

Function Process(Val Data, Options = Undefined) Export
	Var Result, Counter;
	Counter = 0;
	Result = New Array;

	For Each Item In Data Do
		If Item.Enabled Then
			Result.Add(Transform(Item, ?(Options = Undefined, 1, Options.Factor)));
		EndIf;
		Counter = Counter + 1;
	EndDo;

	СчётчикВызовов = СчётчикВызовов + Counter;
	Return Result;
EndFunction

Function Transform(Item, Factor)
	Try
		Значение = Item.Value * Factor;
		If Значение < 0 Then
			Goto ~Negative;
		EndIf;
		Return Item.Owner.Recalculate(Значение).Total;
	Except
		Значение = 0;
	EndTry;

	~Negative:
	Return Значение;
EndFunction

Procedure ВыполнитьДинамически(ИмяМетода) Export
	// Наличие Выполнить отключает переименование приватных без --force
	Выполнить("Process(ПараметрыСеанса.Данные)");
EndProcedure
