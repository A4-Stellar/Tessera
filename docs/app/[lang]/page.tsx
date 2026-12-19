import { redirect } from "next/navigation";

/** The locale root (`/en`) has no content of its own: send readers to the docs. */
export default async function LocaleHome({ params }: { params: Promise<{ lang: string }> }) {
  const { lang } = await params;
  redirect(`/${lang}/docs`);
}
