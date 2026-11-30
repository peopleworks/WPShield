using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Markup;
using System.Windows.Media;

namespace WPShield.Desktop;

internal enum GridColumnKind { Text, Address, Number, Percent, Time }

internal sealed class GridHeaderBindingExtension : MarkupExtension
{
    public bool Tooltip { get; set; }

    // Pass the property itself: WPF's path parser does not resolve an attached property on the internal owner.
    public override object ProvideValue(IServiceProvider serviceProvider) => new Binding
    {
        Path = new PropertyPath("Column.(0)", Tooltip ? GridTable.HeaderHintProperty : GridTable.SortBadgeProperty),
        RelativeSource = new RelativeSource(Tooltip ? RelativeSourceMode.Self : RelativeSourceMode.TemplatedParent)
    }.ProvideValue(serviceProvider);
}

internal static class GridColumns
{
    public static readonly DependencyProperty KindProperty = DependencyProperty.RegisterAttached("Kind", typeof(GridColumnKind),
        typeof(GridColumns), new PropertyMetadata(GridColumnKind.Text));
    public static void SetKind(DependencyObject target, GridColumnKind value) => target.SetValue(KindProperty, value);
    public static GridColumnKind GetKind(DependencyObject target) => (GridColumnKind)target.GetValue(KindProperty);

    internal static void Configure(DataGridColumn column, ResourceDictionary styles, CultureInfo culture)
    {
        var kind = GetKind(column);
        if (column is not DataGridTextColumn text) return;

        if (text.Binding is Binding binding)
        {
            if (kind is GridColumnKind.Text or GridColumnKind.Address)
                binding.Converter = CleanText.Instance;
            binding.StringFormat ??= kind switch
            {
                GridColumnKind.Number => "N0",
                GridColumnKind.Percent => "P1",
                _ => null
            };
            binding.ConverterCulture = culture;
        }
        if (kind is GridColumnKind.Number or GridColumnKind.Percent)
            text.ElementStyle = (Style)styles["GridNumericText"];
        else if (kind == GridColumnKind.Address)
            text.ElementStyle = (Style)styles["GridAddressText"];
        else if (text.ElementStyle == DataGridTextColumn.DefaultElementStyle)
            text.ElementStyle = (Style)styles["GridText"];
        if (kind == GridColumnKind.Text)
        {
            text.MinWidth = Math.Max(56, text.MinWidth);
            if (!text.Width.IsStar) text.Width = new DataGridLength(1, DataGridLengthUnitType.Star);
        }
        else if (text.Width.IsStar)
            text.Width = new DataGridLength(Math.Max(128, text.MinWidth));
    }

    internal static string VisibleText(object row, DataGridColumn column, CultureInfo culture)
    {
        var binding = (column as DataGridBoundColumn)?.Binding as Binding ?? column.ClipboardContentBinding as Binding;
        if (binding is null) return "";
        var value = GridExport.Value(row, binding.Path?.Path);
        if (value is null)
            return (binding.TargetNullValue as string ?? binding.FallbackValue as string) is { } placeholder
                ? DisplayText.Clean(placeholder) : "";

        var format = binding.StringFormat;
        var text = format is null ? Convert.ToString(value, culture)
            : format.Contains('{', StringComparison.Ordinal) ? string.Format(culture, format, value)
            : value is IFormattable formatted ? formatted.ToString(format, culture) : Convert.ToString(value, culture);
        return DisplayText.Clean(text, CsvExport.MaxCell);
    }

    private sealed class CleanText : IValueConverter
    {
        internal static readonly CleanText Instance = new();
        public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
            value is string text ? DisplayText.Clean(text, CsvExport.MaxCell) : value;

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
    }
}

internal sealed class ShareGridColumn : DataGridTextColumn
{
    protected override FrameworkElement GenerateElement(DataGridCell cell, object dataItem)
    {
        var fraction = new ShareBar();
        if (Binding is Binding value) fraction.SetBinding(ShareBar.FractionProperty, new Binding(value.Path.Path));
        var panel = new Grid();
        panel.Children.Add(fraction);
        panel.Children.Add(base.GenerateElement(cell, dataItem));
        return panel;
    }

    private sealed class ShareBar : FrameworkElement
    {
        private static readonly Brush Fill = new SolidColorBrush(Color.FromArgb(110, 22, 119, 111));
        internal static readonly DependencyProperty FractionProperty = DependencyProperty.Register("Fraction", typeof(double?),
            typeof(ShareBar), new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

        static ShareBar() => Fill.Freeze();

        protected override void OnRender(DrawingContext drawingContext)
        {
            if (GetValue(FractionProperty) is double value && double.IsFinite(value) && value > 0)
                drawingContext.DrawRectangle(Fill, null, new Rect(0, Math.Max(0, ActualHeight - 4),
                    ActualWidth * Math.Min(1, value), Math.Min(4, ActualHeight)));
        }
    }
}
